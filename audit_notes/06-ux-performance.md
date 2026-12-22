# Auditoria transversal de UX e performance — Streamlit

**Escopo:** leitura estática de `app.py`, `monitoring_ui.py` e `dashboard_components.py`. Sem execução contra produção e sem alterações no aplicativo. Os efeitos abaixo são inferências do fluxo de código; não foram coletadas métricas de latência, CPU, consultas ou concorrência em runtime.

## Síntese

O app já usa fragments, forms, paginação de fila de chamados e controle de estado para manter a aba selecionada. Os principais custos remanescentes aparecem nos painéis de monitoração: cada atualização refaz a carga completa de hosts/SNMP em mais de um painel, e a visão geral materializa cartões de todos os itens filtrados, sem paginação ou virtualização. A fila de chamados limita a exibição a 100 linhas, mas cada rerun executa contagem, página e varredura de SLA para todos os chamados ativos no escopo. Componentes HTML próprios têm controles que dependem de arrastar e alguns não são controles focáveis, limitando operação por teclado e leitor de tela.

## Achados

### P1 — Fragmentos de monitoração repetem cargas integrais do inventário

**Local:** `monitoring_ui.py:3328-3331`, `3552-3555`, `4009-4012`; chamada da página em `app.py:3627-3641`.

Os fragments do painel geral, detalhe de máquina e SNMP chamam `_load_enriched_monitoring_data(...)` sem passar cache compartilhado. A carga inteira de hosts e alvos é repetida a cada atualização de cada painel. A página cria os três painéis em abas, enquanto o botão “Atualizar painel” executa `st.rerun()` de página em `monitoring_ui.py:3222-3225`. Com 400+ hosts, aumenta trabalho de banco/telemetria e serialização por sessão; múltiplos usuários e intervalos de atualização curtos multiplicam a demanda. Não há medição de duração no código.

**Melhoria:** compartilhar uma leitura/snapshot por sessão e ciclo de atualização; buscar somente os campos necessários em cada painel; oferecer atualização manual ou refresh proporcional à coleta; registrar duração e contagem de linhas/consultas antes e depois. Validar a semântica de fragmentos/abas e pausar a atualização de painéis não visíveis.

**Prioridade:** P1. **Esforço:** M (2–5 dias), incluindo instrumentação e teste com 400+ hosts.

### P1 — Visão geral renderiza cartões para todos os hosts filtrados

**Local:** `monitoring_ui.py:3330-3352` e `3413-3415` em diante; materialização da grade em `dashboard_components.py:634-639`, com um `ResizeObserver` por card em `956-1008`.

A visão geral filtra os dados depois de carregar o conjunto completo e itera por `visible` para construir cartões, em grupos de três. Não há paginação, limite “top N” ou virtualização nessa lista. Cada cartão adiciona HTML/widget Streamlit; em dashboards customizados, cada painel gera elementos DOM e observadores próprios. Em escala de centenas de hosts isso eleva tempo de renderização, tamanho do frontend e custo de layout; o impacto real depende da densidade dos dados e navegador.

**Melhoria:** priorizar resumo agregável, busca/ordenação e lista paginada ou virtualizada de hosts; manter métricas agregadas fora da lista; limitar cartões detalhados a seleção/favoritos/alertas. Para grade customizada, medir custo por quantidade de widgets e reduzir observadores/reconstruções onde possível.

**Prioridade:** P1. **Esforço:** M–L (3–8 dias).

### P1 — Fila de chamados recalcula SLA global no ciclo da página

**Local:** `app.py:5065-5099` e `5100-5116`.

A cada execução da página de chamados, o código executa `COUNT(*)`, busca a página de 100 itens, relê usuários ativos e seleciona todos os chamados ativos no escopo para recalcular SLA; para vencidos novos, persiste flags durante a renderização (`5110-5114`). Portanto, paginação limita a lista exibida, mas não o trabalho dessa varredura. A busca textual usa vários `LIKE '%termo%'` (`5079-5082`), cujo custo tende a crescer sem índice de texto apropriado. O custo por execução aumenta com o conjunto ativo e se multiplica por usuários simultâneos.

**Melhoria:** mover atualização de vencimentos para processo/rotina apropriada ou consulta agregada indexável; computar contagem e resultados apenas quando filtros/página mudarem; preferir busca textual indexada; incluir índices e plano de consulta em teste de carga. Manter a atualização do contador sem percorrer o conjunto em cada interação.

**Prioridade:** P1. **Esforço:** M–L (3–7 dias), depende de esquema e semântica temporal.

### P2 — Alterar filtros dispara consulta a cada edição e a página não volta à primeira

**Local:** `app.py:5058-5064`, `5093-5098`.

Filtros e campo de busca estão fora de `st.form`; cada mudança provoca rerun e nova contagem/consulta. A página atual fica em `ticket_page` mesmo ao alterar filtros, e o valor é apenas limitado ao `page_count` para construção do widget. Se o usuário está em página alta e o novo filtro ainda tem páginas suficientes, pode cair em resultados vazios/inesperados em vez do começo. A busca não oferece botão explícito de aplicar nem debounce.

**Melhoria:** agrupar filtros em `st.form` com botão “Aplicar”; redefinir página para 1 em callback quando os filtros mudarem; indicar filtros ativos e botão de limpar; considerar atraso/debounce para texto caso atualização imediata seja necessária. Apresentar botões anterior/próxima e total, além do campo numérico.

**Prioridade:** P2. **Esforço:** S–M (1–3 dias).

### P2 — Fragmento de conteúdo reduz reruns de widgets, mas ações de navegação e monitoração ainda rerun integralmente

**Local:** fragment principal `app.py:3595-3598`; navegação lateral em `3497-3556`; atualização manual geral/SNMP `monitoring_ui.py:3222-3225`, `4005-4007`.

A função principal usa fragment, e o proxy encaminha reruns para escopo de fragment (`app.py:3584-3593`), prática positiva para interações dentro do conteúdo. Em contraste, cliques de navegação lateral chamam `st.rerun()` integral (`3497-3556`), e botões de atualização geral/SNMP também (`monitoring_ui.py`). Isso reexecuta código fora do fragment de conteúdo, incluindo montagem de navegação e inicialização da página. Em particular, atualizar SNMP provoca rerun do app inteiro mesmo com painel em fragment.

**Melhoria:** usar callbacks/navegação com atualização focada quando suportado; para atualizar painéis, fazer rerun de fragment identificado ou gatilho em callback, não da página inteira. Manter rerun integral apenas quando a mudança afeta estado/layout global. Medir a duração da execução integral e do fragment.

**Prioridade:** P2. **Esforço:** S–M (1–3 dias), condicionado à versão Streamlit e desenho de estado.

### P2 — Seletores de hosts longos e tabelas SNMP sem paginação degradam a descoberta

**Local:** `monitoring_ui.py:3486-3493` (lista completa de hosts em selectbox); `4019-4039` (métricas e um expander por cada item SNMP); `4911-4928` (opções host/tag); `5154-5169` (seletor de máquina).

Listas completas de hosts e de alvos são passadas diretamente a selectbox/multiselect; inventário de tags faz uma consulta distinta sobre todos os IDs. O painel SNMP percorre todos os itens e monta um expander com dashboard por alvo. Em 400+ hosts/targets, escolher um item, varrer o painel e navegar por uma lista extensa exige mais rolagem e renderização. O selectbox oferece busca nativa, mas não restringe opções/carregamento, e não há contagem/paginação do painel.

**Melhoria:** filtros hierárquicos cliente → host, busca dedicada, carregamento seletivo do detalhe e paginação/virtualização da lista SNMP. Usar opção “todos” somente nos resumos agregados; evitar montar os detalhes completos de cada alvo antes de o usuário expandi-lo.

**Prioridade:** P2. **Esforço:** M (2–4 dias).

### P2 — Componentes customizados não têm interação equivalente por teclado

**Local:** `dashboard_components.py:714-735`, `776-782`, `784-869`, `871-953`; mapa em `1256-1315`.

Mover e redimensionar widgets dependem de eventos de ponteiro (`pointerdown`/drag), sem alternativa por teclado, botões direcionais ou ordenação acessível. O controle de resize é um `div` (`777-782`), e o marcador do mapa é outro `div` (`1258-1268`), sem `tabIndex`/semântica de botão. O botão de remover tem `title`, mas não rótulo acessível explícito (`731-736`). O mapa fornece `aria-label` ao marcador, mas isso não o torna focável nem permite editar posição por teclado. Usuários de teclado e tecnologias assistivas não dispõem de operação equivalente nesses recursos.

**Melhoria:** controles semânticos focáveis; aria-label/estado para ações; mover/redimensionar via botões e teclado com anúncio de posição; indicadores de foco visíveis e teste automatizado/manual com teclado e leitor de tela. Considerar respeitar `prefers-reduced-motion` para pulso de alerta (`dashboard_components.py:1042-1043`).

**Prioridade:** P2. **Esforço:** M (3–6 dias).

### P2 — Escala automática reduz texto de widgets até 12% para caber

**Local:** `dashboard_components.py:982-1005`; largura mínima da grade em `658-660`.

O observador tenta corrigir overflow reduzindo a escala até `0.12`, enquanto o cartão corta conteúdo com `overflow:hidden` (`dashboard_components.py:22`). Em viewport estreito, layout denso ou card pequeno, pode caber tecnicamente com texto ilegível ou dados cortados. A grade também impõe largura mínima de 360 px (`658`), podendo causar overflow horizontal em dispositivos menores.

**Melhoria:** definir tamanho mínimo legível; em telas estreitas quebrar grade em uma coluna/empilhar cards; expandir conteúdo ou permitir scroll interno em tabelas; exibir aviso quando o painel não cabe em vez de encolher texto abaixo do mínimo. Validar em 320–390 px, 1280 px e 1920+ px.

**Prioridade:** P2. **Esforço:** M (2–4 dias).

### P3 — Colunas fixas e alta densidade sem validação responsiva explícita

**Local:** `monitoring_ui.py:3222`, `3354-3357`, `3368-3369`; `dashboard_components.py:658-660`.

Painel geral usa seis colunas de métricas, três colunas de cartões SNMP e duas colunas de gráficos. Streamlit pode empilhar colunas conforme o contexto, mas a aplicação não dispõe de breakpoint/ordem móvel para os componentes próprios e a grade tem mínimo de 360 px. A experiência em celular/tablet e em zoom alto não foi testada nesta auditoria.

**Melhoria:** definir hierarquia de conteúdo adaptada a largura: métricas prioritárias primeiro, controles em uma coluna em telas estreitas e tabela/lista como fallback. Testar zoom 200%, orientação retrato, navegação por teclado e tamanhos 320/390/768/1280/1920 px.

**Prioridade:** P3. **Esforço:** M (2–4 dias).

### P3 — Estado de widget e estado persistido não estão sempre alinhados

**Local:** `monitoring_ui.py:3226-3234` e `3491-3494`; parâmetros da aba em `3208-3210`; fila `app.py:5095-5098`.

A retenção da aba selecionada via `st.tabs(key=..., on_change="rerun")` foi implementada intencionalmente e é um bom padrão. Há, contudo, chaves que combinam valor default dinâmico e opções derivadas do inventário. Quando inventário muda, a seleção pode não existir mais ou a página selecionada pode continuar válida numericamente, mas referir-se a outro conjunto de resultados após alteração do filtro. A fila não reseta a página ao mudar o filtro. Não foi possível confirmar problemas específicos de estado em runtime.

**Melhoria:** separar valores aplicados e valores em edição; reconciliar chaves de seleção com as opções atuais em callbacks; ao remover opção selecionada, escolher fallback determinístico e comunicar a mudança. Cobrir troca de cliente/filtro, atualização concorrente de inventário e navegação de página com testes de sessão.

**Prioridade:** P3. **Esforço:** S–M (1–3 dias).

## Práticas já presentes

- `app.py:3595` define um fragment nomeado para o conteúdo principal; várias mutações usam `st.rerun(scope="fragment")`.
- Formulários de criação/edição agrupam submissões para evitar rerun a cada campo em várias partes de `app.py`.
- Fila de chamados usa `LIMIT 100` e `OFFSET` (`app.py:5095-5098`).
- A seleção da aba da monitoração é mantida com chave (`monitoring_ui.py:3208-3210`).
- A consulta histórica do dashboard tem cache local por ciclo (`monitoring_ui.py:1172-1184`).
- Intervalos de atualização são configuráveis. Deve-se garantir que o padrão de 60 segundos e opções disponíveis estejam alinhados à frequência real de coleta, pois atualizações mais frequentes que os dados geram tráfego sem benefício percebido.

## Referências oficiais e comparação de UX

As páginas abaixo foram abertas via fetch e seus endereços confirmados. A documentação do Streamlit recomenda fragments para limitar reruns, forms para agrupar entradas e cache para leituras dispendiosas. Isso sustenta a preferência por atualização localizada e filtro com ação explícita. A documentação do Grafana recomenda dashboards orientados a perguntas, reduzir carga cognitiva e evitar refresh desnecessário; variáveis/drill-down ajudam a navegar de resumo para detalhe. O guia do Datadog recomenda overview no topo, grupos do geral ao específico, testar larguras de 1280 e 2560 px, e aplicar filtros de variáveis aos widgets relevantes. O ManageEngine descreve widgets contextualizados por conjunto de dispositivos/tempo e salvamento explícito de configurações. Esses padrões apoiam paginação, filtros hierárquicos e teste responsivo, sem implicar que o app precise reproduzir a arquitetura dos produtos.

1. Streamlit — *Working with fragments*: https://docs.streamlit.io/develop/concepts/architecture/fragments
2. Streamlit — *Using forms*: https://docs.streamlit.io/develop/concepts/architecture/forms
3. Grafana — *Dashboard best practices*: https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/best-practices/
4. Datadog — *Create an Integration Dashboard*: https://docs.datadoghq.com/extend/integrations/create-an-integration-dashboard/
5. ManageEngine OpManager — *Widgets*: https://www.manageengine.com/network-monitoring/help/widgets.html
6. Datadog — *Best practices for maintaining relevant dashboards*: https://docs.datadoghq.com/dashboards/guide/maintain-relevant-dashboards/

## Limites da auditoria

Inspeção estática apenas; não houve execução local, perfilamento, Lighthouse, teste com leitor de tela, simulação móvel ou teste concorrente com 400+ hosts. Não foi avaliado o domínio de segurança/protocolo nem decisões funcionais de tickets/CRM. Prioridades refletem impacto provável e extensão no fluxo, não uma medição de produção.
