# Integração entre monitoração e chamados

A integração liga as transições de estado notificáveis a chamados sem depender do canal Telegram ou e-mail escolhido. Para cada alvo, um chamado é aberto quando a regra de notificação produz uma entrega ou deixa a notificação em fila. A chave do vínculo considera cliente, máquina, tipo de alvo e nome canônico; assim, host, item SNMP, serviço e ocorrência de segurança não se misturam.

Enquanto o alvo permanece em `WARN`, `CRIT` ou `OFFLINE`, a próxima mudança atualiza o mesmo chamado, sua prioridade e o histórico. Ao voltar a `OK`, o vínculo ativo é encerrado e o chamado passa a `Fechado`. Uma nova ocorrência após a recuperação cria novo chamado. Um chamado encerrado manualmente enquanto o estado segue anormal volta a `Em andamento` se houver nova transição; um cancelado não é reaberto automaticamente.

O servidor valida novamente que a máquina pertence ao `client_id` informado antes de criar ou alterar o chamado. A identidade do cliente é derivada da tabela de máquinas e clientes, não do conteúdo do agente. Cada transição fica em `monitoring_ticket_events`, com chave idempotente por ingestão/alvo/estado/regra; `ticket_history` recebe eventos de abertura, mudança e recuperação. O evento de segurança tem ciclo de encerramento explícito: quando um administrador marca a ocorrência como `Resolvido`, o chamado correlato também é fechado.

## Regra de notificação

O editor agora usa widgets Streamlit reativos, fora de `st.form`, com chaves específicas por regra. Escopo, host, serviço, política por quantidade/janela e parâmetros de flapping atualizam os controles dependentes imediatamente. Salvar persiste a regra; alternar entre regras mantém os valores isolados por ID.

## Banco e instalação

As estruturas `monitoring_ticket_links` e `monitoring_ticket_events`, incluindo índices de unicidade para correlação ativa e replay idempotente, são declaradas no bootstrap idempotente de schema. Ao iniciar o aplicativo, `CREATE TABLE/INDEX IF NOT EXISTS` cria essas estruturas ausentes também em uma instalação já existente; não há migração manual de dados para esta funcionalidade. Faça backup antes de atualizar e permita que o bootstrap execute no primeiro início da nova versão. Nenhum banco foi acessado ou alterado durante a implementação/testes locais.

## Validação local

Os testes de unidade usam uma conexão fake e não acessam PostgreSQL. Cobrem deduplicação, atualização de severidade, fechamento em `OK`, criação de novo incidente em ciclo posterior, bloqueio de cliente divergente e o uso de controles reativos no editor.
