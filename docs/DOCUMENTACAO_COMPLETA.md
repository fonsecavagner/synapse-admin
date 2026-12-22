# Documentação do Synapse Admin

> Instalação nova com PostgreSQL. Não conecte esta distribuição a um banco de produção sem um plano de backup e validação.

Synapse Admin é uma aplicação de gestão para prestadores de serviços e pequenas empresas. Reúne clientes, ativos, chamados, monitoramento, CRM, propostas, financeiro e relatórios. O código é distribuído sob GNU AGPL-3.0; consulte [`LICENSE`](../LICENSE) e o [`README`](../README.md).

## Guias

| Documento | Conteúdo |
|---|---|
| [Instalação do servidor](INSTALACAO_SERVIDOR_E_CONFIGURACAO.md) | Dependências, PostgreSQL, HTTPS, portas e configuração inicial. |
| [Instalação de agentes](INSTALACAO_AGENTES.md) | Sistemas operacionais, instalação, atualização e operação dos agentes. |
| [Manual de uso](MANUAL_DE_USO.md) | Módulos, fluxos e permissões. |
| [Política de checks pendente](CHECK_POLICY_PENDING.md) | Diagnóstico da confirmação de política pelo agente. |
| [Triagem de scripts](SEGURANCA_TRIAGEM_SCRIPTS.md) | Auditoria de scripts e limitações de detecção. |
| [Teste SNMP e chamados automáticos](TESTE_SNMP_E_CHAMADOS_AUTOMATICOS.md) | Teste de comunicação e integração de estados. |

## Arquitetura

O servidor usa Python e Streamlit, PostgreSQL e processos auxiliares para API de agentes, sincronização IMAP e backup. O PostgreSQL é o único backend implementado. A instalação inicial cria os schemas `app` e `telemetry` no mesmo banco; esta distribuição não oferece conversão de bancos legados.

Agentes escritos em Go iniciam conexões de saída para a API do servidor. Alvos SNMP são consultados pelo agente coletor. A interface, o gateway de sessão e a API de agentes podem usar portas separadas. Consulte o guia de instalação e `run_https.sh` para os binds efetivos da versão instalada.

## Módulos

| Módulo | Funções documentadas |
|---|---|
| Clientes, máquinas e acessos | Cadastro, dados de contrato/SLA, ativos, atividades técnicas e cofre de credenciais. Acesso às telas pode ser limitado por módulo e por cliente. |
| Chamados | Criação manual e por IMAP, estados, triagem, comentários, atividades, anexos em diretório privado, timeline e notificações. Anexos têm limite de 20 MiB por arquivo, 50 MiB por lote e até 10 arquivos. |
| CRM e propostas | Pipeline de oportunidades, atividades comerciais, propostas pontuais/recorrentes, revisões imutáveis, PDF e link de aceite. |
| Financeiro | Faturas, lançamentos, importação OFX e reconciliação. Emissão de NFS-e é manual; integrações bancárias não enviam cobranças automaticamente. |
| Monitoramento | Agentes, SNMP v1/v2c/v3, checks REST, discovery com aprovação, dashboards, notificações, relatórios e integração opcional com chamados. |
| Administração | Usuários, MFA, permissões, auditoria, e-mail, Telegram, backups, certificados e configurações. |

### Chamados

Os estados incluem Novo, Em triagem, Em andamento, Aguardando cliente, Resolvido, Fechado e Cancelado. IMAP, SMTP e notificações dependem de configuração válida. Threading de e-mail é conservador; chamados resolvidos ou fechados são somente leitura para interação normal. Administrador pode reabrir ou corrigir com justificativa. SLA usa duração explícita em tempo corrido. Retenção é opcional e configurada pelo administrador.

### Monitoramento e segurança de execução

A API de agentes recebe telemetria pela conexão iniciada pelo agente. Checks REST têm limites e restrições de rede definidos no código. Plugins remotos são executados localmente com os privilégios do serviço do agente e **não são isolados por sandbox**. Assinatura, análise estática ou ClamAV opcional não provam que um script é seguro. Use conta de serviço com privilégio mínimo, revise código e valide em ambiente descartável antes de atribuir plugins.

## Identidade, permissões e dados

Os papéis incluem `admin`, `operator`, `viewer` e **Visualizador de painéis**. O administrador configura acesso por módulo e pode restringir usuários a clientes específicos. MFA TOTP é exigido por padrão; a exceção individual depende do administrador. Bloqueio inicial de login é de 4 tentativas por 4 horas, sujeito à configuração administrativa e controles adicionais por origem.

`APP_ENCRYPTION_KEY` protege credenciais e dados sensíveis cifrados pela aplicação. Tokens de sessão são aleatórios, persistidos como hash e usados por cookie gerido pelo gateway. A chave não cifra as páginas do PostgreSQL; proteja cluster, backups, arquivos e segredo separadamente.

## Configuração de ambiente

A matriz abaixo descreve variáveis presentes em `.env.example`. Valores omitidos são opcionais. A interface também contém configurações persistidas no PostgreSQL; elas não são variáveis de ambiente.

| Variável | Uso |
|---|---|
| `DATABASE_URL` | DSN PostgreSQL; exemplo usa socket Unix local. |
| `APP_ENCRYPTION_KEY` | Chave Fernet para segredos cifrados pela aplicação. |
| `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_NAME`, `ADMIN_PASSWORD` | Provisionamento da primeira conta quando ainda não há usuários. |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | Caminhos alternativos para certificado e chave TLS. |
| `PUBLIC_APP_URL` | Origem HTTPS para links públicos de aceite de propostas. |
| `SESSION_COOKIE_SECURE` | Cookie seguro quando TLS termina em proxy confiável. |
| `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN`, `SESSION_COOKIE_GATEWAY_URL`, `SESSION_COOKIE_GATEWAY_BIND`, `SESSION_COOKIE_GATEWAY_PORT` | Origem e endpoint/bind/porta do gateway de sessão. |
| `SYNAPSE_AUTO_BACKUP_KEY` | Chave opcional para compatibilidade com backups automáticos sem senha própria na interface. |
| `SYNAPSE_AGENT_API_ENABLED`, `SYNAPSE_AGENT_API_BIND`, `SYNAPSE_AGENT_API_PORT`, `SYNAPSE_AGENT_API_TLS` | Ativação, bind, porta e TLS da API de agentes. |
| `SYNAPSE_TELEMETRY_RETENTION_DAYS` | Retenção da telemetria; valores documentados no exemplo: 30, 60, 120, 365 ou 730 dias. |
| `SYNAPSE_SECURITY_EVENT_RETENTION_DAYS` | Retenção de eventos de segurança; `0` desativa expurgo. |
| `AGENT_API_LOG`, `SESSION_CONTROL_LOG` | Caminhos opcionais para logs privados. O log de sessão não deve conter tokens, cookies, corpos ou IPs. |
| `SESSION_CONTROL_LOG_RETENTION_MONTHS` | Retenção dos logs de controle de sessão, em meses. |
| `TICKET_ATTACHMENT_DIR` | Diretório persistente privado para anexos, fora do PostgreSQL. |
| `TICKET_WORKER_LOG`, `BACKUP_WORKER_LOG` | Caminhos opcionais de logs dos workers declarados no exemplo; confirme suporte no launcher antes de depender deles. |

## Limites e integrações

SMTP/IMAP, Telegram e links públicos exigem configuração própria. Financeiro inclui importação OFX e conciliação, mas não transmite pagamentos a bancos. NFS-e permanece rascunho/manual. Plugins locais não têm sandbox. Estado operacional de integrações depende da configuração de cada instalação.

## GitHub e contribuição

Antes de publicar, confira `.gitignore`, remova segredos, certificados, dados reais, logs e artefatos privados. Não inclua `.env`, backups, chaves ou dados de clientes. Preserve `LICENSE` integral. Para relatar vulnerabilidades, não publique segredos ou detalhes exploráveis em issues públicas; use um canal privado mantido pelo responsável do repositório.
