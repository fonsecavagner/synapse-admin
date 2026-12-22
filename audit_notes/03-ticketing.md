# Auditoria do módulo Chamados / Service Desk — Synapse

**Escopo:** revisão estática de `ticket_email.py`, `ticket_events.py`, `ticket_timeline.py`, `ticket_attachments.py`, `ticket_customization.py`, `ticket_sla.py`, `ticket_retention.py`, `ticket_worker.py`, interfaces e DDL de chamados em `app.py`. Nenhum arquivo de código foi alterado e nenhum banco foi acessado. Comparação com capacidades divulgadas/documentadas em fontes oficiais acessadas em 20/12/2026. Prioridade: P0 crítica, P1 alta, P2 média, P3 baixa.

## Achados

### P1 — SLA é só um prazo decorrido de resolução aproximado, não gestão de SLA

`ticket_sla.py:1-7,23-58` interpreta somente duração textual em horas corridas e ignora labels de horas úteis; calcula a meta a partir da abertura, sem tempo de primeira resposta, próximo atendimento ou metas por prioridade/condições. `app.py:5100-5115,5184-5204` materializa o indicador só quando a fila é renderizada, varrendo todos os tickets ativos do escopo, e remove a marca manualmente; não há calendário, pausa, escalonamento, alertas automáticos ou registro de cumprimento. A meta vem de `clients.sla`, compartilhada por todo chamado do cliente. **Risco:** incumprimento não é detectado ou escalado fora de visitas à fila, e o prazo exibido pode não refletir contrato em horário útil. **Solução:** modelo de políticas/metas por prioridade, cliente, canal e tipo; calendário/timezone, relógio de resposta e resolução com start/pause/stop; worker agendado e idempotente para alertas/escalada, trilha e relatórios de conformidade. Jira documenta metas, calendário, condições start/pause/stop e exposição de SLA no portal; Freshdesk documenta primeira/próxima resposta, resolução, horário comercial/calendário e escalation/reminders [1][2]. Desk Manager divulga gatilhos vinculados a SLA e escalonamento [3].

### P1 — Classificação automática do e-mail confia no cabeçalho From para definir tenant

`ticket_email.py:52-79,136-173,321-334` associa remetente a cliente pelo domínio ou regras administrativas de e-mail/assunto/corpo, mas a ingestão não verifica SPF/DKIM/DMARC nem autentica o remetente contra lista autorizada do cliente. A classificação por domínio inclui subdomínios. **Risco:** remetente forjado pode criar chamados atribuídos a um tenant alheio e expor conteúdo do email aos agentes desse cliente; além disso, uma regra por assunto/corpo pode aceitar correspondência incidental. **Solução:** verificar identidade no provedor/cabeçalhos de autenticação, allowlist de remetentes por cliente, classificar como não confiável/sem cliente se a verificação falhar, regra de classificação priorizada com explicabilidade e fila de triagem; jamais usar texto livre como prova de tenant. A própria UI alerta que email pode ficar sem categorização, mas não demonstra autenticidade de origem.

### P2 — Upload limita tamanho e extensão, mas não valida conteúdo de documentos/arquivos comprimidos

`ticket_attachments.py:12-59` bloqueia extensões não permitidas, impõe 20 MiB e verifica magic/formato somente para imagens. PDF, CSV, JSON, DOCX/XLSX, ODT/ODS e ZIP são aceitos com MIME inferido da extensão. `app.py:5808-5843` permite até 10 arquivos por envio, valida em memória e persiste fora do banco. **Risco:** conteúdo adulterado, malware ou arquivo compactado malicioso pode ser armazenado e baixado por operador; a validação de imagem não é análise antimalware. A permissão tenant e o acesso por chamado aparecem em `app.py:5223-5236,5813-5832`, e o armazenamento local usa modos privados (`ticket_attachments.py:62-73,82-124`), controles positivos. **Solução:** validar assinaturas/mime real de todos os tipos, limites agregados e quotas, varredura antimalware/quarentena, nomes neutros no download e `Content-Disposition: attachment`; garantir armazenamento fora da raiz servida, backup conjunto banco+blobs e retenção/limpeza coordenadas. O próprio guia local `docs/ANEXOS_E_SLA_CHAMADOS.md` adverte que dump PostgreSQL não contém blobs.

### P2 — Desempenho degrada com volume na fila: varredura de SLA e consultas N+1

A listagem pagina 100 linhas (`app.py:5094-5098`), mas recalcula SLA buscando todos os tickets ativos do escopo e executa `UPDATE` por ticket (`5100-5115`). Para cada chamado expande interface e consultas separadas para anexos, histórico, atividades, máquina, modelos, preferências, sugestões e permissões (`5223-5248,5755-5789`); fila cheia pode gerar centenas de round-trips. Busca usa `LIKE '%termo%'` em descrição e outros campos (`5080-5082`), não aproveitando índice B-tree. DDL tem índices básicos por anexos/atividades e cliente/updated, mas não índice de fila/status (`app.py:1107`). **Risco:** latência, carga de banco e uso de memória aumentam com dados antigos; relatório de atividades carrega todas as linhas do intervalo para Pandas (`app.py:6860-6880`). **Solução:** mover SLA para worker/eventos, atualizar apenas IDs da página ou vencidos; eager-load/agregação por lote para componentes da tela; índices compostos alinhados a tenant/status/updated_at e busca textual/trigram; limitar/exportar relatórios em streaming e medir query plans.

### P2 — Falha e duplicidade de envio ao solicitante não têm fila de entrega idempotente

`app.py:5297-5315` grava tentativa, faz SMTP fora da transação e depois renomeia o histórico para sucesso/falha. Em crash após aceitar envio pelo SMTP e antes do update, o estado permanece tentativa; interface instrui verificar caixa antes de reenviar, sem chave idempotente ou reconciliação. Atividades/status também podem ser gravados antes de notificações (`5705-5723`). **Risco:** clientes recebem duplicatas e equipe não sabe o estado final. **Solução:** outbox transacional com ID de evento, worker de envio, tentativas/backoff, estado e deduplicação; separar resposta ao cliente de alerta interno e exibir falhas recuperáveis.

### P2 — Recursos de automação operacional e omnichannel são limitados a integrações pontuais

Há ingestão IMAP, regras determinísticas de classificação (`ticket_email.py:82-173`), notificações por email/Telegram e integração de eventos internos (`ticket_events.py:10-108`, `ticket_worker.py:200-296`), formulários/campos customizados e modelos (`ticket_customization.py:10-107`, `app.py:843-908,5240-5283`). Não há motor declarativo de gatilhos/condições/ações, logs por execução/replay, regras de SLA ou roteamento automático. Canais efetivamente observados no código são email e Telegram; sem widget/chat/voz/redes sociais. Jira documenta fluxos com gatilhos, condições e ações e logs de automação [4]. Freshdesk lista email, WhatsApp, web chat e canais sociais [5]. Desk Manager documenta automação por status/SLA e encaminhamento [3]. **Solução/gap:** implementar só os canais e automações alinhados ao público do Synapse, mas abstrair evento/canal e garantir trilha, observabilidade e retry; não é requisito competir em todos canais sem demanda.

### P2 — Falta portal autenticado do solicitante e base de conhecimento

Chamados são criados pela equipe no Streamlit (`app.py:4971-5053`) ou por IMAP; respostas são enviadas por email. Não há interface do cliente para abrir/acompanhar/atualizar solicitações, catálogo de serviços público, FAQ/artigos ou feedback de satisfação nos arquivos e tabelas do escopo. Jira oferece help center/portal e integração com knowledge base, sugestões de artigos e feedback [6]; Freshdesk mantém documentação separada para customização do portal, base de conhecimento e comunidade [7]. **Risco/gap competitivo:** clientes dependem de email e operadores para status; pode ser suficiente em ferramenta interna/operada por MSP, mas não atende autoatendimento quando desejado. **Solução:** avaliar necessidade antes de implementar; se necessária, portal cliente autenticado isolado por tenant, controles de compartilhamento, fluxo de solicitação, artigos com permissões, pesquisa e analytics.

### P3 — Relatórios do módulo têm tempo de trabalho, mas pouca análise de operação/SLA

Existe relatório de atividade/tempo por chamado com CSV e filtro por datas (`app.py:6860-6882`), e exportação geral em outras telas, mas não se vê dashboard dedicado de volume, aging, backlog, primeira resposta, resolução, reabertura, CSAT ou conformidade do SLA. Desk Manager informa relatórios customizados com filtros/colunas e envio recorrente, mais KPIs de chamados [3]; Jira oferece relatórios de service space [8]. **Solução/gap:** estabelecer perguntas operacionais e KPIs antes de ampliar; começar por fila/aging, throughput e SLA após tornar o modelo mensurável, com CSV ou dashboard conforme uso.

### P3 — Retenção é purga irreversível baseada em idade de criação, ainda que tickets possam ser resolvidos recentemente

`ticket_retention.py:11-28,46-75` oferece política opt-in e lotes, usando `created_at` como corte; worker executa a cada 24 horas (`ticket_worker.py:317-339`). **Risco:** política configurada pode apagar ticket com atividade recente, histórico e anexos associados por cascata; não distingue obrigações legais/hold nem arquivamento/anonimização. **Solução:** configurar prazo por última atividade/fechamento, modo dry-run, aviso/relatório, legal hold, política por cliente e expurgo/limpeza transacional de blobs órfãos com auditoria. Ponto forte: desabilitado por padrão e lotes limitados.

## Controles positivos e observações de segurança

- SQL de tickets e upload usa parâmetros para valores (`app.py:5080-5098, ticket_attachments.py:130-140`); SQL dinâmico observado usa identificadores provenientes de colunas consultadas em `information_schema` ou cláusulas de origem constante (`ticket_worker.py:154-173`). Não foi identificado caso claro de SQL injection nos caminhos revisados.
- Permissão de cliente é aplicada na busca da fila (`app.py:5089-5093`) e novamente antes de responder ou anexar (`5291-5296,5813-5832`). Download deriva da lista de tickets já filtrada por tenant. DDL não impõe RLS; proteção depende da autorização da aplicação.
- Comentários/histórico são renderizados com `st.markdown` (`app.py:5794-5799`), sem `unsafe_allow_html=True` nesse trecho; não há evidência concreta de XSS executável na revisão. Conteúdo de email HTML é convertido para texto removendo tags (`ticket_email.py:357-367`).
- CSRF clássico não foi encontrado como endpoint HTTP de mutação nos arquivos auditados; interface é Streamlit, e não foi feita revisão de configuração/deploy/cookies. Evitar afirmar ausência sistêmica de CSRF sem esse contexto.
- `ticket_timeline.py:80-105` limita timeline a 500 eventos e oculta eventos de sistema de perfis não-admin; útil controle de exposição, embora a tela carrega fontes antes do corte.
- Worker deduplica mensagens por caixa e Message-ID, usa TLS IMAP/configuração cifrada e evita registrar corpo/endereço em logs (`ticket_worker.py:200-296`; `ticket_email.py:176-184,370-395`). Armazenamento de blobs é privado e hash validado (`ticket_attachments.py:62-124`).

## Comparativo de capacidades observadas

| Capacidade | Synapse no código auditado | Jira Service Management | Freshdesk/Freshdesk Omni | Desk Manager |
|---|---|---|---|---|
| SLA | Prazo por cliente em horas corridas; vencido calculado na renderização | Metas, calendários, condições e portal | Resposta inicial/recorrente, resolução, horas úteis/calendário, alertas | SLA e gatilhos/escalonamento documentados |
| Automação | Regras limitadas à classificação email e integração de monitoramento | Workflows com triggers/conditions/actions e logs | Workflows e automações documentados | Gatilhos por status/SLA documentados |
| Canais | Manual, IMAP, alertas email/Telegram | Portal, email, chat, Slack/Teams e integrações documentadas | Email, WhatsApp, chat, Facebook/Instagram, voz/SMS conforme produto | Email e chat/canais documentados |
| Portal/KB | Sem portal cliente/KB encontrados; modelos de resposta interna | Portal/help center + knowledge base/feedback | Portal customizável + KB/comunidade | Portal/KB apresentados em materiais; FAQ descreve recursos |
| Relatórios | Tempo de atendimento e CSV; relatórios gerais no app | Relatórios do service space e SLA | Área de reporting/analytics | Relatórios customizados, filtros, recorrência e dashboard divulgados |

## Fontes oficiais verificadas

As páginas abaixo foram abertas com extração de conteúdo em 20/12/2026. Recursos podem depender de SKU/plano; esta comparação registra capacidades documentadas, não equivalência de licenças.

[1]: https://support.atlassian.com/jira-service-management-cloud/docs/create-service-level-agreements-slas/ "Create service level agreements to manage goals"
[2]: https://support.freshdesk.com/support/solutions/articles/37626-understanding-sla-policies "Understanding SLA Policies"
[3]: https://www.deskmanager.com.br/perguntas-frequentes/ "Perguntas frequentes da Desk Manager"
[4]: https://support.atlassian.com/jira-service-management-cloud/docs/set-up-rules-to-automate-repetitive-tasks/ "Set up flows to automate repetitive tasks"
[5]: https://support.freshdesk.com/support/solutions/160647 "Freshdesk Ticketing Channels"
[6]: https://support.atlassian.com/jira-service-management-cloud/docs/set-up-a-knowledge-base-so-customers-can-serve-themselves/ "Set up a knowledge base so customers can serve themselves"
[7]: https://support.freshdesk.com/support/solutions "Freshdesk Support knowledge base and product documentation"
[8]: https://support.atlassian.com/jira-service-management-cloud/resources/ "Jira Service Management Cloud documentation resources"
[9]: https://www.deskmanager.com.br/ "Desk Manager platform"
