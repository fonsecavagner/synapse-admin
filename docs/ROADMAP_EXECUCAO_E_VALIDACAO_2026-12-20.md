# Execução do roadmap de auditoria — 20 de dezembro de 2026

> **Registro histórico:** este relatório descreve o estado do checkout em 20/12/2026 e não representa a política atual para plugins. A atualização de 21/12/2026 removeu o requisito de sandbox e passou a executar plugins diretamente no host; consulte `SEGURANCA_TRIAGEM_SCRIPTS.md` e `INSTALACAO_AGENTES.md` para as instruções vigentes e os riscos.

## Escopo e segurança operacional

As alterações foram aplicadas no checkout de sandbox `/tmp/controle`. Nenhum PostgreSQL real/de produção foi acessado, consultado, migrado ou alterado. Não houve teste de restauração real, pentest, benchmark de frota ou validação em navegador. O objetivo foi corrigir os itens de baixo risco aplicáveis ao código e registrar dependências que exigem decisão, infraestrutura ou medição.

## Fase imediata — aplicada e testada

- CRM e propostas: adicionada revalidação do cliente autorizado para leituras e mutações, incluindo testes de escopo vazio, cliente revogado e IDs não autorizados.
- Ingestão IMAP: mensagens sem identidade autenticada confiável permanecem sem associação automática a tenant e vão para triagem.
- Chamados/SLA: cálculo e atualização do vencimento ficam limitados aos chamados efetivamente exibidos; a UI os identifica como estimativa em horas corridas, não como SLA contratual.
- Monitoração: adicionada instrumentação agregada de carga, sem introduzir cache compartilhado ou afirmar suporte a uma quantidade de hosts sem benchmark.
- Financeiro: a soma de faturas/NFS-e no relatório foi rotulada como valor nominal por vencimento, explicitamente diferente de saldo a receber.

A execução de testes após a fase imediata registrou **148 aprovados, 1 ignorado e 30 subtests aprovados**. Os testes Go e a compilação sintática dos módulos então alterados também passaram.

## Fase de 30 dias — aplicada e testada

- OFX: importação limitada por quantidade de transações únicas, além do limite existente de tamanho do arquivo.
- Anexos de chamados: validação de tipo/conteúdo e limites individuais/agregados; a submissão é validada integralmente antes de persistir qualquer arquivo. Mantidos armazenamento fora do banco e deduplicação por hash de imagem.
- Dashboards: controles de teclado/foco acessíveis foram adicionados e cobertos por testes.
- API do agente: saturação de workers responde `503` com `Retry-After: 2`.
- Operação: incluído guia de recuperação PostgreSQL/roles.

**Não implementado:** varredura antimalware real. Ela depende de serviço externo/quarentena e política operacional. A validação de anexos reduz alguns riscos de conteúdo, mas não equivale a antivírus. Arquivos enviados ainda precisam ser incluídos no procedimento de backup/restauração.

Depois da integração do limite agregado de anexos à UI e das alterações de 30 dias, a suíte completa registrou **160 aprovados, 1 ignorado e 30 subtests aprovados**; `go test ./...` e `py_compile` dos módulos e testes foram concluídos sem erro.

## Fase de 90 dias — alterações seguras aplicadas e testadas

- Retenção de chamados: elegibilidade exige que tanto `created_at` quanto `updated_at` antecedam o corte. Uma atualização recente adia o expurgo, mesmo quando o ticket é antigo.
- Retenção de chamados: a tela administrativa oferece prévia somente leitura da contagem elegível; gerar a prévia não apaga dados. A ativação continua desabilitada por padrão e exige confirmação explícita.
- A regra continua abrangendo qualquer status quando habilitada; registros dependentes podem ser removidos por cascata. A prévia não é um backup nem uma retenção legal.

Após essas alterações, a suíte Python completa registrou **161 aprovados, 1 ignorado e 30 subtests aprovados**. `go test ./...` passou e `py_compile` passou para os módulos e testes alterados.

## Melhorias competitivas compatíveis por módulo

- **Monitoração:** fortalecidos limites de carga, respostas de backpressure e acessibilidade dos dashboards. A instrumentação é local/agregada e não assume carga máxima suportada.
- **Chamados:** reforçados isolamento por tenant na classificação de e-mails, limite/tipo de anexos, semântica explícita do prazo estimado e prévia de retenção; upload de anexos valida o conjunto antes de salvar.
- **CRM/propostas:** aplicada revalidação de autorização baseada no escopo atual do cliente.
- **Financeiro:** separação semântica entre valor nominal de faturas por vencimento e saldo em aberto.
- **Operação:** orientação de recuperação PostgreSQL e privilégios/roles documentada.

Essas melhorias tornam alguns fluxos mais seguros/claros, mas não demonstram paridade com Checkmk, Zabbix, Nagios, PRTG, Jira Service Management, Freshdesk, Desk Manager, HubSpot, Zoho, Odoo ou Omie. A comparação original e suas URLs/fontes permanecem em `AUDITORIA_COMPLETA_MELHORIAS_COMPETITIVIDADE_2026-12-20.md`.

## Itens não executados nesta distribuição

- **Escala 400+ hosts, rollups/downsampling, particionamento, proxy/HA e paralelismo de plugins:** dependem de benchmark representativo, SLO e medição de cardinalidade/armazenamento. Não se deve afirmar capacidade de 400+ hosts sem essas medições.
- **Saúde da monitoração, manutenção/silenciamento com expiração, descoberta/aprovação em lote e on-call:** são oportunidades do roadmap, mas não foram implementadas por não haver definição de UX/política operacional suficiente para alterar o comportamento de alertas e descoberta sem risco de ocultar falhas.
- **SLA contratual, calendário, pausas e escalonamento:** depende de decisão de negócio sobre calendário, fuso, prioridades e relógios. O produto continua apresentando prazo estimado em horas corridas.
- **Plugin remoto:** implementado sandbox Linux fail-closed com bubblewrap; ainda faltam sandbox para outros sistemas operacionais, inventário operacional dos hosts opt-in e validação com agentes implantados. Nenhum endpoint de produção foi inspecionado. Como o sandbox atual não oferece rede, sockets ou dados do host, plugins que dependem de acesso a bancos/serviços/processos locais podem não funcionar.
- **Portal/KB, omnichannel amplo e automação avançada de chamados:** exigiriam isolamento multi-tenant, fluxo de autenticação, operação e decisão de produto.
- **RMM/controle remoto, fiscal/contabilidade ou ERP:** não implementados; fora do escopo expressamente autorizado.
- **Taxonomia de propostas, CSAT, aging/throughput, reconciliação avançada de ativos e privacidade/retenção de contatos:** oportunidades para planejamento posterior; algumas exigem política de negócio/privacidade.

## Repetição dos testes

No checkout da distribuição:

```bash
PYTHONPATH=. ./.venv/bin/pytest -q
go test ./...  # executar a partir de synapse-agent/
python3 -m py_compile app.py agent_api.py finance_integrations.py ticket_attachments.py ticket_retention.py dashboard_components.py monitoring_ui.py crm.py proposals.py ticket_email.py ticket_sla.py tests/test_tenant_scope_crm_proposals.py tests/test_ticket_email_identity.py tests/test_monitoring_load_instrumentation.py tests/test_ticket_sla_render_scope.py tests/test_finance_import_limits.py tests/test_ticket_attachment_content_limits.py tests/test_dashboard_keyboard_access.py tests/test_agent_api_backpressure.py tests/test_ticket_retention_and_reply_content.py
```

## Distribuição

O pacote full associado a este relatório contém o código do servidor e agente, dependências declaradas, testes, licença e documentação. Exclui segredos locais (`.env`), bancos/dumps, logs, caches, ambientes virtuais e binários compilados. Antes de instalar, siga o guia de instalação, configure PostgreSQL de teste/nova instalação e faça a revisão local do `.env.example`. Não use PostgreSQL de produção para testes de código ou migrações.

## Incremento de monitoração — descoberta, checks de rede e sandbox de plugins

- **Descoberta de entidades:** a interface agora filtra na sequência cliente → host → itens daquele host. A lista não é renderizada de forma plana; a consulta é paginada em até 500 registros, com seletor explícito de cliente e host. Nomes repetidos de clientes/hosts recebem desambiguação.
- **Checks DNS/TCP/TLS/HTTP:** formulários por protocolo aparecem como subabas dentro de “Modelos prontos Synapse”, com uma subaba adicional de checks atribuídos. Checks são validados no formulário, podem ser aplicados a múltiplos hosts-agentes ativos do escopo do usuário e são mesclados sem substituir configurações existentes; repetição exata não altera a política, colisão de nome é rejeitada, máximo de 16 por agente e 100 hosts por lote. Remoções na aba de atribuídos também revalidam tenant, host e modo agente.
- O editor JSON por host foi removido. O formulário geral da política preserva checks configurados em outras abas e a aplicação/remoção dos checks atualiza somente `monitoring_rules_json`, sem chamar a rotina que altera alvos SNMP. A atribuição consulta novamente o vínculo cliente/máquina, status do agente e `monitoring_mode` dentro da transação.
- **Referência Checkmk:** a interface segue o modelo de checks ativos associados a hosts e os parâmetros compatíveis (nome, destino FQDN, porta, timeout; método/caminho HTTP). Os limites/diferenças estão registrados em `docs/CHECKS_DE_REDE_REFERENCIA_CHECKMK.md`, junto às fontes públicas Checkmk: `https://docs.checkmk.com/latest/en/active_checks.html`, `https://checkmk.com/integrations/check_dns`, `https://checkmk.com/integrations/check_tcp`, `https://checkmk.com/integrations/check_httpv2` e `https://checkmk.com/integrations/check_cert`. Não foi copiado código Checkmk. Não há nameserver/IP esperado/autoridade em DNS, diálogo de strings TCP, thresholds de expiração TLS ou verificação de conteúdo HTTP; destinos privados continuam bloqueados pelo agente.
- **Plugins remotos:** a execução agora exige bubblewrap no Linux; valida-se caminho absoluto, binário regular de propriedade de `root` e não gravável por grupo/outros. O sandbox cria namespaces (rede incluída), ambiente limpo, binds somente leitura de runtime/plugin, `/proc` próprio, `/tmp` tmpfs de 64 MiB, timeout existente e saída máxima de 1 MiB. Interpretadores suportados nessa sandbox: `sh`, `bash` e `python3`. Ausência/erro do runtime e sistemas não Linux bloqueiam execução sem fallback. O opt-in por host não contorna a exigência.
- Limitação operacional relevante: sem rede, sockets ou diretórios de dados do host, plugins que precisem consultar bancos, serviços locais, arquivos de configuração ou processos do host não funcionam atualmente. Ainda não há sandbox específico para Windows/macOS/BSD. O sandbox reduz exposição, mas não é garantia absoluta nem inclui limites de CPU/memória por cgroup. `bubblewrap` não está instalado neste sandbox; foram testadas as políticas de falha fechada e montagem de argumentos, mas não uma execução ponta a ponta em Linux com runtime.
- **Validação deste incremento:** suíte Python completa: **173 aprovados, 1 ignorado, 30 subtests aprovados**; `go test ./...` aprovado no Linux e os testes do collector compilaram para Windows/amd64 e macOS/arm64; `py_compile` aprovou 92 arquivos Python. Nenhum PostgreSQL real/de produção foi acessado.
