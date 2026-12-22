# Dashboard principal por cliente

O menu **Monitoração → Dashboard do Cliente** apresenta um painel padrão para cada cliente com máquinas ou alvos SNMP monitorados. A seleção de cliente usa somente os clientes já autorizados para a sessão. Preferências, filtros de hostname e consultas históricas são limitados ao cliente selecionado.

O painel contém os 11 elementos da referência: indicadores de estado/alertas (1), janela temporal e atualização (2), estados de hosts (3), histórico de problemas dos hosts (4), estados dos serviços/itens (5), histórico de problemas dos serviços (6), histórico de notificações enfileiradas (7), histórico total de serviços monitorados (8), visão geral de hosts por estado (9), principais alertas com contagem/host/item/estado (10) e filtro de hostname com inclusão ou exclusão por curingas `*` e `?` (11).

Os oito cartões de dados (3–10) são obrigatórios e não podem ser removidos. Usuários com permissão de edição podem mover/redimensionar os cartões na grade, definir largura/altura pelos controles e escolher tipos de visualização compatíveis com cada conjunto de dados. Layout, tipo de gráfico, janela e frequência de atualização são gravados por cliente; eles não sobrescrevem preferências dos demais clientes.

## Como os históricos são interpretados

- Os históricos de problemas de hosts e serviços são contagens de transições registradas no período, não uma reconstrução do estado de cada host em todos os instantes.
- O painel de notificações conta itens registrados na fila de notificações; uma entrada enfileirada não prova que Telegram ou e-mail foi entregue.
- A série de total de serviços usa snapshots de serviços configurados, alvos SNMP e interfaces, gravados junto a cada telemetria recebida. Ela começa a acumular a partir da instalação desta versão; não há backfill inventado para datas anteriores.
- Snapshots usam o horário original da coleta e são idempotentes por máquina/horário, inclusive para telemetria armazenada temporariamente pelo agente e enviada depois de uma indisponibilidade.

Os períodos disponíveis incluem 1, 6 e 24 horas, 7, 30, 60, 120 e 365 dias. A retenção histórica continua sujeita à configuração de retenção de telemetria do servidor.

## Persistência

As tabelas `monitoring_client_dashboard_preferences` e `monitoring_service_count_samples`, além dos índices de consulta por cliente/horário, fazem parte do bootstrap normal do schema de telemetria. Não há script manual de migração. O conteúdo de séries é podado pela rotina existente de retenção de telemetria.
