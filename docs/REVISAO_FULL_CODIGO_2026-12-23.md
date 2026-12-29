# Revisão do código Synapse Admin — 23/12/2026

## Resultado executivo

A revisão estática não identificou vulnerabilidade crítica demonstrável nas áreas inspecionadas de segurança, autenticação e execução do agente. Foram encontrados problemas concretos de desempenho em relatórios e de navegação por páginas. As correções verificáveis foram aplicadas e cobertas por testes.

Esta revisão não substitui um pentest, uma análise dinâmica de dependências nem testes com um banco de produção. Não houve acesso a dados reais, configuração implantada, navegador ou tráfego de produção.

## Alterações aplicadas

- **Relatórios de atividades:** o bootstrap PostgreSQL agora declara índices para filtrar atividades por data e resolver a relação de atividades de máquina com chamados. Os índices são criados de forma idempotente junto à inicialização do schema.
- **Fila de chamados:** mudar categoria, busca, status, prioridade ou responsável retorna a paginação para a primeira página. Isso evita exibir uma página sem resultados quando os filtros reduzem a quantidade de chamados.
- **Lista de acessos:** a consulta agora calcula o total no escopo permitido, limita a página ao intervalo existente, reinicia a página ao mudar empresa ou tamanho e diferencia lista vazia de página sem resultados.
- **Agente Go:** Esta observação descreve a revisão histórica de 23/12/2026; o mínimo atual é Go 1.27.5.
- **Testes:** foram adicionados testes unitários para reset e limite de páginas e uma verificação dos índices no schema de instalação inicial.

O cookie de autenticação continua sendo de sessão do navegador. Isso é intencional: fechar o navegador encerra a persistência local, conforme o requisito de controle de sessão definido para o sistema. Não alterei essa política para emitir um cookie permanente.

## Achados ainda relevantes

### Relatórios podem materializar históricos extensos

A tela de relatório de tempo de atendimento consulta atividades entre datas, mas permite deixar ambas vazias para incluir todo o histórico. O resultado é mantido em listas e também convertido para estruturas de exibição e CSV. O PDF geral carrega atividades das máquinas selecionadas em lote e ordena os registros em memória. Os novos índices ajudam filtros por data; eles não eliminam o custo de carregar históricos completos.

**Próxima melhoria recomendada:** medir com `EXPLAIN (ANALYZE, BUFFERS)` e volume representativo. Depois, considerar paginação da visualização, exportação em streaming e agregados temporais para relatórios longos. Manter explícita a opção de exportar todo o histórico.

### Dashboard de cliente recalcula históricos em cada atualização

O fragmento do dashboard do cliente consulta status atual e várias séries históricas, inclusive janelas de até 365 dias. Ele pode recalcular o mesmo intervalo em atualizações sucessivas sem novos eventos.

**Próxima melhoria recomendada:** testar acima de 800 hosts (até 400 agentes foi medido neste documento; 600 e 800 foram medidos com dados sintéticos em [SEGURANCA_SERVIDOR_ANTIATAQUES.md](SEGURANCA_SERVIDOR_ANTIATAQUES.md)). Avaliar índices compostos, cache curto e agregados por hora/dia somente depois de comparar planos e resultados.

### Revisão de segurança

A inspeção estática incluiu caminhos de autenticação/sessão, escopo por cliente, API de agentes, plugins/scripts, anexos, SQL e uso de segredos. Não foi observado um defeito de segurança concreto nas amostras examinadas. A cobertura foi estática e amostral; não incluiu fuzzing, teste dinâmico, pentest, análise de dependências contra bases atualizadas nem validação da implantação TLS, proxy e permissões do servidor.

### Estabilidade e interface

A análise do diff e dos caminhos de sessão não demonstrou um defeito novo de estabilidade. A revisão visual não foi executada em navegador. Os testes presentes validam contratos de renderização fullscreen e limites de tela, mas não substituem testes manuais de navegação, rotação e acessibilidade em Chrome/Firefox.

## Validação executada

- Testes Python focados: **16 aprovados**.
- Suíte Python completa: **343 aprovados, 1 ignorado e 38 subtestes aprovados**.
- `make test` do agente Go: **aprovado**.
- `make build-all`: **nove binários multiplataforma** compilados; manifesto da versão **1.2.3** gerado. Resultado histórico daquela revisão; não representa o manifesto da versão atual.
- `git diff --check`: sem erros de whitespace.

Os testes não se conectaram ao banco de dados de produção. A melhora de tempo de consulta ainda precisa ser medida com uma base de volume representativo.
