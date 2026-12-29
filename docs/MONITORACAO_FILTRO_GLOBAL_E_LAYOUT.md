# Monitoração: filtro global de cliente, contagem unificada e modo de edição

Este documento descreve as mudanças da versão **1.6.10** na Monitoração (itens "Pacotes A, B e C" da revisão de usabilidade; Pacote C a partir da 1.6.11). O Pacote D (unificação do detalhe do dispositivo e do resumo SNMP, preferência única de atualização automática, redimensionamento por arrasto como padrão e menu "⋯" nos dashboards) continua para uma próxima entrega.

## 1. Filtro global de cliente

Logo abaixo do título da Monitoração existe o seletor **Cliente (todas as abas e relatórios)**. Ele substitui os seletores de cliente que existiam em cada aba (`Painel Geral → Filtrar por cliente`, `Detalhes da Máquina → Cliente`, `Agentes, Chaves e SNMP → Filtrar por cliente`).

- O filtro vale para **Visão Geral de Clientes, Dashboards Personalizados, Painel Geral, Detalhes da Máquina, Dispositivos SNMP, Agentes, Chaves e SNMP (inclusive a descoberta de itens) e Relatórios de Monitoração**, e continua ativo ao trocar de aba.
- **Todos os clientes** só aparece quando o usuário pode acessar mais de um cliente monitorado, e só é aplicado quando o usuário escolhe essa opção.
- No primeiro acesso o filtro abre em um cliente. A última escolha fica salva por usuário na tabela `telemetry.monitoring_user_preferences` (`username`, `client_filter`, `updated_at`) e é restaurada no próximo login. Se o cliente salvo não existir mais no escopo do usuário, o filtro volta para o primeiro cliente acessível.
- O escopo de permissões continua sendo aplicado antes: a lista de clientes vem apenas das máquinas e alvos SNMP que o usuário pode ver. Um usuário restrito a determinados clientes nunca vê os demais no filtro.
- Ao trocar o filtro, as seleções das abas que dependem do cliente (máquina do dashboard, máquina do detalhe, máquina do editor de agentes, cliente da descoberta e dos relatórios) são limpas **antes** de os widgets serem criados, evitando erros de "valor fora das opções" do Streamlit.
- Atalhos como **Abrir painel do dispositivo** (Dispositivos SNMP) ajustam o filtro global para o cliente do coletor automaticamente.
- A legenda ao lado do seletor mostra a contagem unificada do escopo: *N host(s) monitorado(s): X com agente SynapseAgent + Y via SNMP · OK · Atenção · Crítico · Offline*.

## 2. Contagem unificada (agentes + SNMP)

Todas as telas usam o mesmo critério: **host monitorado = máquina com agente SynapseAgent + alvo SNMP**, com o estado normalizado (`OK`, `WARN` → **Atenção**, `CRIT` → **Crítico**, `OFFLINE`, `PENDING`, `REVOKED`, `UNKNOWN` → **Sem dado**). A implementação fica em `monitoring_filter.py` (`unified_monitoring_hosts`, `monitoring_status_counts`, `monitoring_counts_by_client`).

No **Painel Geral**, os indicadores passam a ser **Hosts monitorados, OK, Atenção, Críticos, Offline e Sem dado**, calculados com o mesmo filtro de cliente e de estado aplicado aos cartões e à lista SNMP. O gráfico *Status dos hosts monitorados por cliente* inclui os alvos SNMP.

## 3. Motivo do estado no topo do detalhe da máquina

Na aba **Detalhes da Máquina**, logo abaixo do nome, o bloco **Estado atual** mostra o motivo do estado (função `machine_state_reasons`):

- para **Atenção/Crítico**, a contagem de itens e uma tabela com os itens que provocaram o estado, ordenados com os críticos primeiro (Item específico, Detalhe/resultado e Ação sugerida);
- para **Offline**, a data da última coleta; para **Pendente** e **Chave revogada**, a orientação correspondente;
- para **OK**, a confirmação de que não há alertas ativos.

Os achados do **SCA** continuam contados à parte (menu *Resultados da coleta SCA desta máquina*), com a quantidade informada no resumo.

## 4. Visão Geral de Clientes: "Editar layout"

Na Visão Geral de Clientes, os cartões da grade ficam **fixos por padrão**. Quem tem permissão de edição usa:

1. **Editar layout** — libera arrastar e redimensionar os cartões;
2. **Salvar layout** — grava posições, tamanhos e tipo de gráfico do cliente;
3. **Descartar alterações** — volta ao layout salvo.

Enquanto se edita, o layout fica como **rascunho na sessão** (`clientdash_layout_draft_<cliente>`) e nada é gravado no banco ao arrastar; a gravação ocorre somente em **Salvar layout**. O menu avançado *Personalizar os oito painéis (tipo de gráfico, largura e altura)* continua disponível, com o botão **Salvar personalização dos painéis**. **Salvar janela e atualização** grava somente janela e intervalo. Os oito painéis obrigatórios nunca são removidos.

Os indicadores passam a usar os rótulos **Atenção**, **Crítico / offline** e **Itens monitorados críticos**, a legenda perdeu a numeração interna e o rodapé foi reescrito sem referências numéricas.

## 5. Carregamento por aba e estado dos widgets

- Só a **aba aberta** é executada. As abas usam `st.tabs(..., key="monitoring_main_tabs", on_change="rerun")` e cada bloco verifica `tab.open`. O mesmo vale para os submenus *Detalhes* e *Modelos prontos Synapse* e para 18 menus recolhíveis pesados (SCA, alertas, regras, descoberta, modelos, MIBs, semáforo, itens, SMART, entre outros).
- Os campos usam `persist_state="page"`: texto digitado, seleções e filtros continuam com o valor escolhido ao trocar de aba e voltar.
- Regras seguidas para não quebrar widgets: o `session_state` só é gravado **antes** do widget ser criado ou dentro de callbacks (`on_change`); os callbacks do filtro global limpam as chaves dependentes; valores carregados do banco (cliente, formato de tela) entram via `index=`/padrão do widget.

## 6. Estruturas do banco

A tabela `telemetry.monitoring_user_preferences` faz parte do bootstrap do schema de telemetria (`ensure_telemetry_schema`), como as demais. As tabelas `monitoring_service_latest` e `monitoring_service_events` também passaram a ser criadas no bootstrap (antes eram criadas na primeira telemetria recebida; agora nenhum DDL é executado no caminho de ingestão). A distribuição é destinada a instalação nova. A criação automática de schema não autoriza atualização ou conversão de bancos de versões anteriores.

## 7. Testes

- `tests/test_monitoring_global_filter.py` — funções puras do filtro, rótulos Atenção/Crítico, contagem unificada, preferências por usuário e verificação estrutural da página.
- `tests/test_monitoring_global_filter_apptest.py` — execução real (Streamlit AppTest) do padrão do filtro: primeiro acesso, escolha explícita de "Todos", gravação no callback, limpeza das seleções dependentes e persistência ao trocar de aba.
- `tests/test_monitoring_package_a_ui.py` — motivo do estado, modo Editar layout e rótulos.
- `tests/test_client_dashboard_edit_mode_postgres.py` — integração com PostgreSQL real: preferências por usuário e ciclo Editar layout → Salvar/Descartar na Visão Geral.

## 8. Reorganização das abas (Pacote C, 1.6.11)

As oito abas viraram cinco:

| Antes | Agora |
|---|---|
| Visão Geral de Clientes | **Visão Geral** |
| Dashboards Personalizados | **Dashboards** |
| Painel Geral · Detalhes da Máquina · Dispositivos SNMP | **Dispositivos** › *Painel Geral* · *Detalhes da Máquina* · *Dispositivos SNMP* |
| Agentes, Chaves e SNMP · Agentes (downloads) | **Administração** › *Agentes, chaves e SNMP* · *Downloads do agente* |
| Relatórios de Monitoração | **Relatórios** |

- As subabas também usam `st.tabs(..., key=..., on_change="rerun", default=...)`: só a subaba aberta executa.
- As abas dependem do perfil; quando falta permissão, a aba não aparece.
- **Sessões antigas**: antes de criar as abas, `_migrate_monitoring_tab_state` converte o rótulo guardado (por exemplo *Detalhes da Máquina* → *Dispositivos* + subaba *Detalhes da Máquina*). A gravação ocorre antes da instanciação dos widgets, sem erro de chave já instanciada.
- **Atalhos** (*Abrir painel do dispositivo*, *Máquinas monitoradas → detalhes*) usam `_open_monitoring_detail_tab`, que define a aba e a subaba em callback.
- **Tela cheia** guarda e restaura os novos rótulos (*Visão Geral* e *Dashboards*); a restauração ocorre antes das abas, como antes.
- Mensagens que citavam a antiga aba passam a indicar **Monitoração › Administração › 'Agentes, chaves e SNMP'**.

Testes: `tests/test_monitoring_tabs_reorganization.py` (migração de rótulos, permissões, atalho e execução real de subabas lazy com AppTest), `tests/test_dashboard_fullscreen_rendering.py::test_tabs_reorganized_package_c` e `tests/test_no_duplicated_widget_blocks.py` (regressão do erro `StreamlitDuplicateElementKey` causado por bloco duplicado).

## 9. Instruções do token ao revogar e refazer negociação (1.6.12)

O token de reinstalação aparece em **Monitoração → Administração → Agentes, chaves e SNMP**, no painel do agente, abaixo de **Revogar e refazer negociação**. Ao clicar em **Revogar e refazer negociação (reinstalação)**, o token único e os comandos de primeira conexão (Linux/macOS e Windows, com `--ca-cert` para certificado autoassinado) agora aparecem **logo abaixo dos botões do agente**, onde foi clicado, e permanecem na tela até **Ocultar instruções do token**. O resultado fica na sessão (`mon_reissue_result`) apenas até ser ocultado. A criação de token em **Parear agente** continua usando o mesmo bloco de instruções (função `_render_enrollment_token_block`).
