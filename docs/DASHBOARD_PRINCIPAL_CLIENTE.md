# Dashboard principal por cliente

A aba **Monitoração → Visão Geral de Clientes** apresenta um painel padrão para cada cliente com máquinas ou alvos SNMP monitorados. O cliente vem do **filtro global de cliente** e a lista usa somente os clientes já autorizados para a sessão. Preferências, filtros de hostname e consultas históricas são limitados ao cliente selecionado.

O painel contém, sem numeração interna: **indicadores** (OK, Atenção, Crítico / offline, Itens monitorados críticos e Notificações no período), **janela temporal** e **atualização**, **estados de hosts**, **histórico de problemas dos hosts**, **estados dos itens monitorados**, **histórico de problemas dos itens**, **histórico de notificações enfileiradas**, **histórico total de itens monitorados**, **visão geral de hosts por estado**, **principais alertas** com contagem/host/item/estado e **filtros de hosts** com inclusão ou exclusão por curingas `*` e `?`. Contagem de hosts soma agentes e alvos SNMP.

Os oito cartões de dados são obrigatórios e não podem ser removidos. A grade fica **fixa por padrão**: com permissão de edição, **Editar layout** libera arrastar e redimensionar, **Salvar layout** grava e **Descartar alterações** volta ao layout salvo. Durante a edição o layout é rascunho na sessão (`clientdash_layout_draft_<cliente>`) e o banco só muda em Salvar. O modo avançado *Personalizar os oito painéis (tipo de gráfico, largura e altura)* tem o botão **Salvar personalização dos painéis**; **Salvar janela e atualização** grava janela e intervalo. Layout, tipo de gráfico, janela e frequência de atualização são gravados por cliente; eles não sobrescrevem preferências dos demais clientes.

## Como os históricos são interpretados

- Os históricos de problemas de hosts e serviços são contagens de transições registradas no período, não uma reconstrução do estado de cada host em todos os instantes.
- O painel de notificações conta itens registrados na fila de notificações; uma entrada enfileirada não prova que Telegram ou e-mail foi entregue.
- A série de total de serviços usa snapshots de serviços configurados, alvos SNMP e interfaces, gravados junto a cada telemetria recebida. Ela começa a acumular a partir da instalação desta versão; não há backfill inventado para datas anteriores.
- Snapshots usam o horário original da coleta e são idempotentes por máquina/horário, inclusive para telemetria armazenada temporariamente pelo agente e enviada depois de uma indisponibilidade.

Os períodos disponíveis incluem 1, 6 e 24 horas, 7, 30, 60, 120 e 365 dias. A retenção histórica continua sujeita à configuração de retenção de telemetria do servidor.

## Persistência

As tabelas `monitoring_client_dashboard_preferences`, `monitoring_service_count_samples`, `monitoring_user_preferences` (filtro global por usuário) e as de itens monitorados (`monitoring_service_latest` e `monitoring_service_events`), além dos índices de consulta por cliente/horário, fazem parte do bootstrap normal do schema de telemetria. Não há script manual de migração. O conteúdo de séries é podado pela rotina existente de retenção de telemetria.
