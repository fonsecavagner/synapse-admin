# Checks de monitoramento: Nutanix AHV / Prism

**Pesquisa verificada em 20 dez. 2026.** Recomendações limitadas ao ecossistema Nutanix; as prioridades abaixo distinguem o que é suportado por fontes oficiais do que deve ser testado por versão. Prism Element (PE) é o caminho de coleta mais comprovado por integração pública de monitoramento; Prism Central (PC) oferece visão consolidada de clusters registrados. O PC é uma instância separada e pode monitorar/gerir múltiplos clusters [1].

## Checks recomendados (ordem de valor)

| Prioridade | Check | Valor e método de coleta | Compatibilidade/risco |
|---|---|---|---|
| P1 | Disponibilidade da API e erro de coleta | Chamada REST de leitura ao Prism por HTTPS; diferenciar timeout, TLS, autenticação e erro HTTP. Expor idade da última coleta e falhas. ferramenta de monitoração de mercado separa chamadas de cluster, host e container, com itens próprios de erro da coleta [2]. | Excelente para agente Go leve: cliente HTTP reutilizável, JSON e poucas requisições agregadas. Timeout configurável no template de cluster (10 s por padrão) [2]. Não consultar cada entidade individualmente a cada ciclo. |
| P1 | Saúde do cluster e hosts/nós | Coletar estado/saúde e contagem/estado de hosts a partir de endpoints de leitura disponíveis na release. ferramenta de monitoração de mercado distribui templates para cluster e host com descoberta automática [2]. | Alto valor operacional; IDs estáveis e descoberta de baixa frequência reduzem custo. Confirmar nomes de campos/limiares por AOS/PE. Não afirmar estado específico de CVM sem validar endpoint e permissão: evidência oficial consultada não detalha tal check. |
| P1 | Alertas/eventos | Ler alertas ativos, severidade e estado; alertas/eventos no PC centralizam notificações dos clusters registrados [1][3]. | Alto valor, coleta incremental/paginada quando disponível e deduplicação por ID/estado. Evitar polling intensivo e alertar somente mudanças/novos itens. |
| P2 | Capacidade dos containers | Capacidade total, livre/usada e fator de replicação. O template oficial ferramenta de monitoração de mercado descobre storage containers e expõe total, livre, usado e replication factor [2]. | Amplo valor e baixo payload; limitar descoberta a ciclo mais longo (o template usa heartbeat de 1 h para descoberta/valores estáveis) [2]. Fator de replicação é configuração, não taxa/saúde de replicação. |
| P2 | Inventário/estado de VMs | Descobrir VMs e estado operacional; priorizar contagem e estados agregados, com descoberta filtrável. A documentação ferramenta de monitoração de mercado confirma discovery de cluster/host/container, mas não comprova aqui modelo de check de VM da integração [2]. | Implementar somente com endpoint/release documentados e política de cardinalidade. Em ambientes grandes, reduzir atributos e frequência; não fazer N+1 requests por VM. |
| P2 | Desempenho (latência/IOPS) | Incluir somente quando a API da versão expuser a métrica e unidade adequadas para cluster/container/VM. Prism documenta charts de métricas de storage controller, inclusive IOPS e latência [4]; ferramenta de monitoração de mercado declara “basic metrics” para cluster [2]. | Valor alto para saturação, mas risco elevado de disponibilidade/semântica histórica. Verificar endpoint, resolução, unidade, janela e escopo em cada release; não inferir que todo chart tem API estável. Começar com poucos agregados. |
| P3 | Tarefas | Opcional: estado/progresso de tarefas assíncronas para identificar operações presas/falhadas, não como substituto da saúde. A API Prism v4 descreve tasks como operações assíncronas persistentes e fornece status/progresso [5]. | Só priorizar se a release/alvo suporta a API (documentação informa PC mínimo 2024.3 para fetch task). Consultar tarefas recentes/ativas; histórico amplo gera ruído e carga. |
| P3 / condicional | Replicação | Monitorar apenas métricas de replicação/atraso/estado se endpoint oficial da versão expuser esses dados. | Não há evidência suficiente nas fontes consultadas para recomendar métrica de atraso de replicação ou declarar endpoint universal. Não confundir replication factor de container com status de replicação. |

## Segurança e limites operacionais

Usar conta técnica somente leitura com RBAC mínimo; o template oficial ferramenta de monitoração de mercado recomenda criar usuário Nutanix com role **Viewer** [2]. Preferir HTTPS com validação de cadeia e hostname: o template indica verificação TLS `full` por padrão e timeout configurável [2]. Nunca desabilitar validação em produção. No agente Go: allowlist fixa de métodos/endpoints de leitura, sem shell/comandos arbitrários; timeout por requisição, limite de resposta, backoff com jitter, cache curto, concorrência limitada e paginação. A API v4 documenta paginação (parâmetro de página) e respostas com `totalAvailableResults` [5]; usar páginas e filtros/$select quando suportados.

**Limites e compatibilidade:** não foi possível confirmar um limite numérico universal de rate-limit para Prism em fontes acessíveis. Portanto aplicar polling conservador e adaptar-se a respostas 429/5xx/Retry-After se presentes; validar em ambiente do cliente. O template ferramenta de monitoração de mercado atual documenta PE 6.5.5.7 / API v2.0 como testado, apesar de várias versões ferramenta de monitoração de mercado listadas [2]. Nutanix mantém APIs por versões e Prism API Explorer para descobrir operações [6]; não presumir equivalência v2/v3/v4 nem retrocompatibilidade. PC e PE são alvos distintos: validar autenticação, RBAC, endpoint e compatibilidade em cada deployment antes de habilitar checks. A documentação PC 7.6 também declara máximo de 10 sessões concorrentes de usuário (UI/API combinadas) [1], razão adicional para evitar muitas conexões paralelas.

## Gaps a validar

1. Endpoints atuais e campos exatos para saúde de cluster/nó/CVM e descoberta/estado de VM em cada versão PE/PC instalada.
2. Endpoint e unidades/resolução disponíveis para latência/IOPS, por entidade e release; não se comprovou cobertura uniforme de v4.
3. Endpoint oficial de alertas/eventos e tarefas utilizável por RBAC de leitura em todos os releases, filtros incrementais e limites numéricos de API/rate limit.
4. Métricas de replicação (estado/lag) apropriadas; fator de replicação do container, por si só, não confirma replicação saudável.

## Referências (fontes primárias)

1. Nutanix, **Prism Central Overview**, guia PC 7.6, última atualização 17 dez. 2026. https://portal.nutanix.com/docs/Prism-Central-Guide-vpc_7_6:mul-pc-overview-c.html
3. Nutanix, **Monitoring Entities – Alert and Event Monitoring**, guia PC 7.6, última atualização 17 dez. 2026. https://portal.nutanix.com/docs/Prism-Central-Guide-vpc_7_6:mul-activity-entities-pc-c.html
4. Nutanix, **Prism 7.0 — Chart Metrics**, publicado 4 dez. 2024 (referência de charts/métricas; não valida por si só endpoint API). https://portal.nutanix.com/docs/Web-Console-Guide-Prism-v7_0:wc-analysis-metrics-r.html
5. Nutanix Developers, **Prism APIs v4.3 — Tasks / Fetch a task**, versão v4.3, consultado em 20 dez. 2026. https://developers.nutanix.com/api-reference?namespace=prism&version=v4.3
6. Nutanix, **Nutanix Prism API**, última atualização 3 out. 2025. https://portal.nutanix.com/page/solutions/TN-2042-Prism:tn-nutanix-prism-api.html
