# Revisão técnica do Synapse Admin

**Data:** 21 de dezembro de 2026  
**Escopo:** duplicidades, segurança, desempenho, PostgreSQL, interface fullscreen e agente Go.  
**Execução:** revisão local em `/tmp/controle`. Nenhum banco PostgreSQL de produção foi acessado ou alterado.

## Resultado

Foram corrigidos defeitos reproduzíveis no bootstrap PostgreSQL de notificações, na leitura/atualização de estados de monitoração, nos limites do ciclo de plugins locais e na montagem fullscreen. A suíte Python, as verificações Go e uma execução real do componente em Chromium headless passaram. A aplicação inteira não foi conectada a um banco nem testada contra um ambiente de produção.

A varredura de código confirmou o PostgreSQL como único backend no projeto revisado. Não foram encontradas chamadas para outro mecanismo de persistência.

## Correções aplicadas

- **Bootstrap de notificações:** substituído o executor incompatível com psycopg3 pelo helper PostgreSQL `telemetry.execute_ddl_script`, que executa cada instrução DDL separadamente.
- **Consulta de estado por máquina:** estados prévios agora são buscados em lote por máquina, aproveitando a chave `(machine_id, service_name)`, em vez de uma consulta por serviço.
- **Amostras atrasadas:** ingestão não permite que um evento mais antigo substitua o estado mais recente.
- **Fullscreen:** após montar o novo painel, a camada normal residual e os estilos inline antigos são removidos; a tela recebe a cor de fundo da paleta. Cada dashboard em grade reserva uma linha virtual transparente 12x1 abaixo dos widgets. A linha não é persistida nem aparece como widget editável. Na troca de proporção, o host anterior agora executa sua limpeza, desconecta os `ResizeObserver` e remove raízes fullscreen residuais inclusive dentro de `ShadowRoot`, preservando a árvore ativa até a nova montagem terminar.
- **Redimensionamento dos tiles:** a atualização de escala foi deslocada para `requestAnimationFrame`. Isso eliminou o ciclo de `ResizeObserver` observado no primeiro smoke test.
- **Ciclo de plugins Go:** plugins locais ficam limitados a 128 por ciclo e a 60 segundos de orçamento agregado; itens adiados geram aviso. O cache de plugins remotos fica limitado a 256 entradas e remove revisões que não estão atribuídas. Plugins remotos ainda atribuídos não são limitados nem removidos por essa limpeza.
- **Teste do bootstrap:** ajustado o docstring para descrever o mock de psycopg3 sem citar mecanismo de banco não usado pelo projeto.

## Evidência de fullscreen

O componente foi executado em Chromium headless, sem iniciar o app ou conectar-se a um banco. Quatro hosts com `ShadowRoot` foram montados em sequência para simular as trocas entre `16:9`, `16:10`, `21:9` e `Full`. Cada troca deixou um único host e uma única raiz ativa; todas as raízes anteriores foram desconectadas. O retorno ao modo normal removeu a raiz e o marcador fullscreen, sem erros JavaScript. Em todos os formatos, a área vazia abaixo do último widget mediu pelo menos uma linha de grid. Nenhum widget de rodapé foi criado no DOM; o host terminou a 44 px da borda inferior do viewport.

O teste exercita a montagem do componente e a substituição de proporções. Ele não reproduz a navegação Streamlit completa, o clique real no botão, o teclado Escape em um browser interativo nem o retorno da sessão sob diferentes versões de navegador. As regressões de saída e retorno continuam cobertas por testes estáticos do fluxo Streamlit.

## Segurança e duplicidades

A varredura global confirmou que os caminhos de persistência do projeto usam PostgreSQL. A busca por `eval`, `exec`, `shell=True`, `pickle.loads` e `yaml.load` não encontrou chamadas de execução insegura no Python. O único resultado de `eval` é uma string indicativa na lista de assinaturas de scripts maliciosos, não uma chamada executável.

A revisão estática foi dividida em cinco frentes. Não foi confirmado neste incremento um caminho adicional de código duplicado que justificasse remoção. O padrão mais relevante de duplicidade de consultas identificado na telemetria foi substituído pela leitura em lote.

Riscos já identificados na auditoria estática anterior permanecem fora deste conjunto de correções: revalidação de escopo por cliente em alguns fluxos de CRM/propostas e mutações de ativos; execução de plugins remotos no host sem isolamento de processo; ingestão de telemetria e renderização que ainda podem gerar carga síncrona; e o modelo de SLA de chamados, que não equivale a um motor contratual com calendário, pausa e escalonamento.

A análise estática de scripts e assinaturas conhecidas não prova que um script seja seguro. Como a execução local de plugins foi mantida, recomenda-se manter autoria administrativa restrita, revisar diffs e hashes antes da atribuição, registrar aprovação e execução, executar o serviço com o menor privilégio possível e testar plugins em hosts controlados. A varredura de padrões não substitui sandbox nem análise comportamental.

## PostgreSQL e capacidade

A melhoria de consulta usa a chave primária já existente para carregar estados por máquina. A proteção contra amostras antigas preserva a ordenação temporal do estado. Não foram criados índices nem alterado schema em banco ativo. Índices adicionais devem ser escolhidos após `EXPLAIN (ANALYZE, BUFFERS)` em cópia representativa, pois não houve acesso a dados ou estatísticas de produção.

Os limites de 128 plugins e 60 segundos reduzem o risco de um ciclo local monopolizar o agente. São limites de segurança operacional, não uma garantia de escala para qualquer inventário. A meta de 400 hosts requer teste de carga representativo, com cardinalidade, intervalo de coleta, número de usuários, consultas, retenção e backlog observados.

## Recomendação sobre Go

Não recomendo migrar agora módulos Python para Go. Os gargalos observados são dominados por round-trips ao PostgreSQL, reruns/renderização Streamlit e ingestão síncrona. Reescrever esses caminhos em Go não elimina consultas repetidas, contenção ou reconstrução de interface.

A recomendação é otimizar as consultas e os limites de carga em Python, instrumentar tempos e volume por rota/painel, e medir ingestão, consultas e renderização antes de decidir. O agente já usa Go para coleta local, onde o modelo de distribuição binária e execução concorrente oferece benefício prático. Uma migração adicional só deve ser avaliada com perfilamento que mostre CPU Python como gargalo dominante e com cálculo de custo de manutenção, empacotamento e suporte multiplataforma.

## Validações executadas

- **Python:** `PYTHONPATH=. pytest -q` — 254 aprovados, 1 ignorado e 30 subtestes aprovados.
- **Sintaxe Python:** `compileall` — aprovado.
- **Go:** `gofmt -d`, `go vet ./...` e `go test -race ./...` — aprovados.
- **Chromium headless:** montagem em quatro hosts/ShadowRoots distintos, troca de `16:9`, `16:10`, `21:9` e `Full`, limpeza de raízes e observers, retorno ao modo normal e ausência de erros JavaScript — aprovados.
- **PostgreSQL:** nenhum acesso a produção; os testes de banco são mocks ou testes locais sem conexão externa.

## Distribuição

O novo pacote full inclui o código, documentação, testes, dependências travadas, licenças e os nove binários do agente presentes em `synapse-agent/dist`. Arquivos `.env` locais, chaves/certificados, logs, caches e o dump encontrado em `output/` ficam fora do pacote. O manifesto de release dos agentes permanece incluído.
