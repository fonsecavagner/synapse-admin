# Manual de uso do Synapse Admin

## Objetivo e navegação

O Synapse Admin reúne clientes, máquinas, acessos, atendimento, monitoração, CRM, propostas e acompanhamento financeiro. A barra lateral mostra **Clientes**, **Máquinas**, **Acessos**, **Chamados**, **Monitoração**, **CRM**, **Financeiro**, **Relatórios** e os grupos de **Configurações** liberados para a conta. Para o administrador, **Minha Empresa** fica dentro de **Configurações**, acima de **Usuários**.

Clientes abre uma lista de cartões. Máquinas e Acessos mantêm rotas internas de cadastro/edição; **Cadastrar** e **Editar** abrem os formulários da própria lista e **Cancelar**/salvar retorna aos cartões. Configurações é expansível e exibe os submenus conforme a permissão.

Todos os horários exibidos são do **servidor**, com seu fuso configurado. Datas contratuais são apresentadas como datas. A hora do navegador e a coleta original do cliente não deslocam os horários do atendimento.

## Visão geral

A entrada padrão dos operadores é **Visão Geral**. Ela mostra indicadores dos registros autorizados, atalhos e alertas de permissão para conferir novos clientes, máquinas e acessos. Abra a Visão Geral ao iniciar a jornada, consulte os alertas no topo da barra lateral e escolha o trabalho seguinte.

O perfil **admin** tem acesso integral. Operadores usam os módulos atribuídos na ficha de usuário. Uma conta marcada como **dashboard_viewer** vê somente Monitoração/painéis e não participa da atribuição de chamados. A aplicação verifica a permissão novamente no servidor; alterar um botão no navegador não concede acesso.

## Clientes

### Lista e ficha

Use **Filtrar por cliente** na lista. Os cartões mostram o nome de exibição: empresa, quando preenchida, ou contato na falta dela. Exibem também atendimento e SLA. **Visualizar** abre a ficha; **Voltar aos clientes** retorna.

A ficha mostra empresa, contato, e-mail principal, telefone, documento, contrato, vencimento, cliente de contrato, atendimento, SLA, dia mensal da fatura, e-mails adicionais e domínios para triagem. **Visualizar dados para emissão de notas** revela razão social, CPF/CNPJ fiscal, e-mail fiscal, inscrição municipal, código do serviço e instruções. **Visualizar observações** exibe até 5.000 caracteres.

### Cadastrar ou editar cliente

Clique em **Cadastrar cliente** no topo da lista ou **Editar** no cartão. Somente uma sessão edita o registro; o formulário exige o bloqueio de edição e pode ser cancelado antes de salvar.

Preencha **Nome do contato**, **Empresa**, **E-mail principal**, **Telefone**, **Tipo de documento** e **Número do CPF/CNPJ**. CPF/CNPJ é validado pelos dígitos verificadores e salvo sem pontuação. A tabela de **E-mails adicionais** contém **Descrição** e **E-mail**, por exemplo Financeiro, Técnico ou Gerência.

Em **Domínios do cliente para triagem automática de chamados**, separe por linhas, vírgulas ou ponto e vírgulas. Domínios compartilhados entre clientes não permitem escolher um cliente por palpite; a associação incerta fica para revisão.

Em **Preferências de aviso ao cliente sobre chamados**, selecione E-mail e/ou Telegram e informe o **ID numérico do chat Telegram do cliente**, individual ou grupo autorizado. A preferência define o canal, não força todos os avisos a serem enviados ao cliente.

Em **Contrato, SLA e cobrança**, escolha **Tipo de contrato** (Mensal, Anual, Por demanda, Prazo determinado, Outro), informe **Vencimento do contrato** como DD/MM/AAAA, **Valor mensal**, **SLA**, **Tipo de atendimento** (VIP, NORMAL, AVULSO), **Cliente de contrato**, **Tipo de pagamento** e **Dia fixo mensal de vencimento da fatura** (1 a 31 ou não configurado). O vencimento fornece alertas de emissão; não gera nota fiscal nem cobrança bancária.

Em **Dados para notas fiscais**, preencha nome/razão social, CPF/CNPJ, e-mail, inscrição municipal, código de serviço e instruções. Em **Observações**, registre dados operacionais. Esses campos abastecem a conferência e os rascunhos do Financeiro, sem transmissão a órgãos fiscais.

A exclusão exige `can_delete_clients` para operador; admin também pode excluir. Marque a confirmação permanente. **Excluir cliente** remove também máquinas e acessos vinculados. O histórico de chamados pode conservar a referência ao cliente sem referência cadastral.

## Máquinas

### Lista e detalhes

**Máquinas** abre os cartões. Filtre por empresa e escolha 25, 50 ou 100 máquinas por página. **Visualizar** abre a ficha; **Voltar às máquinas** retorna. Cada máquina recebe um **ID sequencial por cliente**, como ID0001, diferente do IP.

A ficha apresenta nome, hostname, tipo, sistema operacional, IP, série, serviços e observações. Virtualizadores mostram plataforma e VMs vinculadas; VMs mostram o virtualizador. A ficha relaciona atividades com data, início, fim e descrição.

### Cadastro, virtualização e monitoração

Use **Cadastrar máquina** ou **Cadastrar**. A edição fica em **Editar máquina e atividades**, dentro dos painéis expansíveis. Cadastre primeiro o cliente.

Selecione **Empresa / cliente**, **Tipo** (Servidor, Desktop, Notebook, Firewall, Roteador, NAS/Storage, Máquina virtual, Outro), e informe **Nome/apelido da máquina**, **Hostname**, **Sistema operacional / versão**, **Endereço IP** IPv4/IPv6, **Número de série**, **Serviços instalados**, **Observações** e **Tags de classificação** separadas por vírgula. Hostname/CIDR não são aceitos no campo IP.

Em máquinas tipo Servidor, **Classificação de virtualização** aceita Nenhuma, Virtualizador ou VM. Um Virtualizador recebe plataforma e VMs já classificadas como VM do mesmo cliente. Uma VM exige um virtualizador existente desse cliente. Confira o vínculo ao alterar cliente, tipo ou classificação.

Em **Monitoramento da máquina**, escolha o modo de coleta. Para agente, configure **Intervalo do agente** e **Este agente também atua como coletor SNMP**. Ao salvar, o token inicial aparece; copie-o e gerencie-o novamente em Agentes, Chaves e SNMP.

Para SNMP, escolha um coletor ativo do mesmo cliente, versão e perfis MIB opcionais. Para cadastrar um alvo direto, use o botão **Cadastrar alvo SNMP** ao lado de **Máquina monitorada (agente ou SNMP)** em Agentes, Chaves e SNMP: ele abre o formulário (coletor, nome, IP/host, porta, categoria, community v1/v2c ou usuário/segurança/protocolos/senhas v3) com os botões **Cadastrar alvo SNMP** e **Cancelar**; ao salvar ou cancelar os campos são limpos. Alvos já cadastrados continuam editáveis por **Gerenciar**, que mostra o botão **Cancelar** ao lado de **Salvar** (descarta o que foi digitado sem alterar o alvo). O alvo continua sendo máquina/host do cliente, mas não instala agente nem recebe token próprio. Informe IP/host SNMP (vazio usa o IP da máquina), porta UDP, community para v1/v2c, ou usuário/segurança/protocolos/senhas para v3. As credenciais são cifradas e entregues ao coletor.

A exclusão de máquina exige `can_delete_machines` para operador ou perfil admin, confirmação e respeita os vínculos ativos. As atividades da máquina usam data, início, fim, descrição, forma de atendimento, causa e resultado; edite-as pela página de edição da máquina.

## Acessos

**Acessos** lista credenciais agrupadas por cliente e máquina, com filtro de empresa e 25, 50 ou 100 itens por página. **Visualizar** mostra serviço, usuário, URL/endereço e observações. **Voltar aos acessos** retorna à lista.

**Cadastrar acesso** pede **Cliente**, depois **Máquina** do cliente selecionado. Informe **Sistema / serviço**, **Usuário / login**, **Senha**, **URL / endereço de acesso** e **Observações**. Sistema/serviço e senha são obrigatórios. Salve com **Salvar acesso criptografado**. **Editar** no cartão permite atualizar a credencial sem trocar seu vínculo com a máquina.

**Mostrar senha** só é exibido para contas autorizadas por `can_view_access_passwords`. A revelação registra auditoria e revalida o escopo do cliente. **Ocultar senha** retira a visualização. Uma conta de consulta continua vendo os metadados, não a senha. Nunca compartilhe a senha em chamados ou capturas de tela.

## Chamados

> Os campos encadeados de classificação (como criar à mão, com telas) estão no [Manual passo a passo: criação dos campos dos chamados](manual/manual-criacao-campos-chamados.pdf).


### Fila, filtros e novo chamado

**Chamados** reúne chamados manuais e importados. No topo há duas visões: **Dashboard** (estatísticas) e **Lista de chamados**. A lista abre sempre na categoria **Em aberto**: Novo, Em triagem e Em andamento. Operadores e visualizadores veem **Todos**, **Em aberto**, **Meus chamados**, **Na fila**, **Aguardando atendimento**, **Em andamento** e **Resolvidos**; **Fechados**, **Excluídos** e **Cancelados** aparecem somente para administradores. Para ver todo o histórico escolha **Todos**. **Aguardando atendimento** agrega Novo e Em triagem.

Abaixo das categorias ficam quatro filtros: **Cliente**, **Buscar chamado**, **Prioridade** e **Responsável**. A busca considera título, cliente, máquina e solicitante. O **filtro Cliente** fica salvo por usuário: ao reabrir a tela, a última escolha volta selecionada; escolha **Todos os clientes** explicitamente quando quiser a fila completa. O filtro Situação também é lembrado enquanto você atende um chamado. A fila mostra 100 itens por página e a paginação só aparece quando há mais de uma página.

**Clique em qualquer linha da tabela para abrir o chamado** em tela própria, com o botão **← Voltar à lista** no topo. Estados: **Novo**, **Em triagem**, **Em andamento**, **Resolvido**, **Fechado** e **Cancelado**. Prioridades: Baixa, Normal, Alta e Urgente. Novo chamado pede cliente, máquina opcional, nome/e-mail do solicitante, título, descrição, prioridade, responsável e campos personalizados. Máquinas e responsáveis são filtrados pelo acesso e elegibilidade.

### Atendimento, triagem e mesclagem

No detalhe, a coluna esquerda traz o e-mail de abertura (corpo em texto legível, sem códigos HTML), a **Classificação** em uma única linha com o botão **Classificar/Alterar**, a área **Interação com o chamado** e a linha do tempo. A coluna direita traz o **Resumo do chamado**: Status, Prioridade, Responsável e **Salvar situação**, SLA, cliente, máquina e solicitante. O motivo do estado (ex.: vencido ou crítico) aparece logo abaixo do resumo. Mudar status, prioridade ou responsável é registrado no histórico e não envia e-mail ao cliente. **Triagem: associar cliente e máquina** corrige a associação para um cliente autorizado. Não escolha cliente apenas por semelhança de nome. **Mesclar chamado duplicado** aponta a origem ao chamado de destino.

**Classificação em diálogo:** ao clicar em **Classificar**, abre um diálogo com os campos em duas colunas. Campos derivados aparecem logo abaixo do campo pai e os campos sem dependência ficam agrupados em **Campos sem dependência**. Os botões **Salvar classificação**, **Limpar classificação** e **Cancelar** ficam na mesma linha; **Cancelar** descarta as mudanças, restaura os valores salvos e mostra o aviso "Alteração da classificação descartada".

### Interação: responder, nota e atividade

A interação usa três abas coloridas, cada uma com o seu próprio botão:

- **✉ Responder ao cliente** (azul): envia e-mail ao solicitante. O destinatário aparece visível ("Para: Nome email"). A aba fica indisponível com aviso quando o solicitante não tem e-mail válido ou não há conta SMTP configurada em **Envios por e-mail**.
- **🔒 Nota interna** (âmbar): **Salvar nota (não envia ao cliente)**. A equipe recebe um aviso interno pelo Telegram, quando configurado.
- **⏱ Atividade** (verde): **Registrar atividade** com tempo, forma de atendimento, causa e resultado, e **Cancelar** ao lado (limpa os campos sem gravar). Depois de registrar, os campos também ficam limpos; **Concluir edição** libera o bloqueio, limpa o formulário e volta à lista. A atividade não altera o status do chamado. Além da edição de chamados, exige `can_log_ticket_activity` para operador.

**Bloqueio de edição:** ao clicar em **Responder ao cliente** você assume o bloqueio do chamado para a sua sessão, até clicar em **Concluir edição** ou ficar 15 minutos sem atividade. O mesmo usuário que recarregar a página ou reabrir a aba retoma o bloqueio.

**Tempo da atividade:** os campos Início e Fim começam **vazios** (nada é registrado por engano). Use o **cronômetro** (iniciar/pausar) ou preencha manualmente. O tempo total do chamado é exibido no resumo.

**Notificar o cliente sobre esta atividade** é uma única caixa, **desmarcada por padrão**; só ao marcá-la o cliente recebe um e-mail com a descrição da atividade. Com a caixa marcada aparecem **Canais deste aviso** (sempre com **E-mail** marcado; Telegram opcional) e **E-mail de resposta ao cliente**, que já vem com o **e-mail usado para abrir o chamado** (solicitante). Os outros e-mails cadastrados do cliente aparecem logo abaixo, e **Não enviar e-mail** fica no fim da lista para quando quiser avisar só pelo Telegram.

### Anexos, histórico e respostas

Anexos podem ser adicionados à resposta (vão ao cliente) ou à nota (internos). Cada anexo tem o rótulo **Vai ao cliente**, **📥 Recebido do cliente** ou **🔒 Interno** e o destino é validado no servidor. **Anexos que o cliente manda por e-mail** (ao abrir ou responder um chamado) entram sozinhos no bloco **Anexos do chamado** como **Recebido do cliente**, com os mesmos tipos aceitos no upload; no texto aparece a linha *Anexos recebidos: …* e, para arquivos recusados, *Anexos ignorados: nome (motivo)*. Imagens recebidas também têm **Exibir imagem**. Se o arquivo recebido já estiver no chamado (mesmo conteúdo), **nada muda**: um PDF interno do técnico que o cliente devolve continua **Interno** com o nome do técnico, e um **Vai ao cliente** continua igual. A troca de marcação só acontece quando o operador anexa o arquivo pela tela. Anexo recebido não é reenviado ao cliente a menos que você o anexe manualmente a uma resposta. Os limites da aplicação são **20 MiB por arquivo**, **50 MiB por lote** e **10 arquivos**. A área de upload fala em português (**Escolher arquivos**, **Arraste o arquivo aqui ou use o botão ao lado**). Abra/baixe os anexos autorizados pelo diálogo. Anexos de imagem (PNG, JPEG, GIF, WebP e BMP) têm o botão **Exibir imagem / Ocultar imagem**, tanto na lista de anexos quanto na linha do tempo; o conteúdo é conferido pelo servidor antes de ser mostrado (SVG não é exibido por segurança). Não inclua segredos desnecessários.

A **linha do tempo** reúne criação, mudanças de estado, atribuições, atividades, anexos e marcos do atendimento. Cada item recebe uma etiqueta: **Enviado ao cliente** (e-mails e avisos que saíram), **Recebido** (e-mails e respostas do solicitante), **🔒 Interno** (notas e atividades sem envio) e **Sistema** (status, prioridade, responsável, classificação). Use os botões **Mostrar** para filtrar. Códigos `[cid:…]` de imagens embutidas são ocultados e a assinatura do e-mail fica recolhida. Chamados Resolvidos/Fechados são somente leitura: reabra antes de editar.

Em **Campos e respostas dos Chamados**, o admin cadastra textos reutilizáveis, modelos ativos/inativos e **Padrões de sugestão manual** por status, forma de atendimento e causa. No atendimento, o editor mostra **Conta de envio**, **Assinatura**, **Modelo de resposta** e **Carregar modelo** (que preenche a mensagem como sugestão); revise antes de enviar. Modelos e respostas não enviam uma mensagem sozinhos.

### SLA, arquivamento e reabertura

O SLA contratual é texto. Se houver duração numérica explícita em minutos, horas ou dias, a aplicação calcula vencimento a partir da criação no relógio do servidor. Não existe calendário de horário comercial. Textos 24x7 ou com **úteis** não geram prazo numérico. O vencimento não muda automaticamente o status.

**Limpar marcação de SLA** registra a limpeza da indicação aplicável. **Arquivar** remove o chamado da fila com confirmação e autor/instante; **Desarquivar** retorna-o. Arquivar preserva anexos e histórico. **Excluir** é diferente e exige `can_delete_tickets` para operador ou perfil admin; remove também os registros dependentes do chamado.

A reabertura de chamado resolvido/fechado é **exclusiva de administradores**. O diálogo registra o motivo e as alterações. Operadores não podem contornar essa regra por outra rota.

## Monitoração

Na versão atual, a Monitoração possui **Visão Geral, Problemas ativos, Previsões, Dashboards, Dispositivos, Administração, Agendas de manutenção e Relatórios**; Relatórios depende da permissão de acesso.

- **Dispositivos** reúne quatro subabas: **Painel Geral** (NOC, semáforos e máquinas monitoradas), **Detalhes da Máquina**, **Dispositivos SNMP** e **Meus gráficos**.
- **Administração** reúne **Agentes, chaves e SNMP** e **Downloads do agente**, quando há releases compiladas. Exige permissão de edição ou admin. Desde a 1.6.32, **Agentes, chaves e SNMP** tem quatro subabas, carregadas só quando abertas:
  - **Agentes e SNMP:** *Exibir ou ocultar máquinas nos painéis*, *Parear agente de monitoração ou SNMP*, *Biblioteca de MIBs*, *Modelos prontos Synapse* (com as subabas *Modelos prontos*, *Criar / editar script*, *Checks nativos do agente*, *Monitoramento API REST* e *Atribuir aos agentes e gerenciar*) e o editor **Agentes configurados, SNMP e chaves assimétricas**.
  - **Coleta e descoberta:** *Descoberta de itens · aprovação e retenção*.
  - **Alertas e regras:** *Regras de limiar*, *Regras de comportamento*, *Alertas de monitoramento por Telegram e E-mail* e *Regra de notificação por host ou item monitorado*.
  - **Segurança (SCA):** *Avaliação de Segurança (SCA · CIS, SSG, STIG e vulnerabilidades)*.
  - As subabas **Alertas e regras** e **Segurança (SCA)** são visíveis somente para o administrador. Operador com edição vê **Agentes e SNMP** e **Coleta e descoberta**.
- **Relatórios** aparece quando o usuário tem acesso a relatórios.

O perfil de painéis vê somente **Visão Geral** e **Dashboards**. Ao atualizar, a aba que estava aberta na versão anterior é levada para a nova posição (por exemplo, *Detalhes da Máquina* abre em *Dispositivos › Detalhes da Máquina*). Só a aba e a subaba abertas são carregadas; os campos mantêm o que foi digitado ao trocar de aba.

Logo abaixo do título existe o **filtro global de cliente** (*Cliente — todas as abas e relatórios*). Ele vale para todas as abas e para os relatórios, continua ativo ao trocar de aba e fica salvo por usuário: no primeiro acesso abre em um cliente e, depois, volta à última escolha. **Todos os clientes** só aparece quando você acessa mais de um cliente monitorado, e só é aplicado quando você escolhe essa opção. Usuários restritos a determinados clientes veem apenas esses no filtro. Só a aba aberta é carregada e os campos mantêm o que foi digitado ao trocar de aba. Detalhes: [MONITORACAO_FILTRO_GLOBAL_E_LAYOUT.md](MONITORACAO_FILTRO_GLOBAL_E_LAYOUT.md).

### Visão Geral

Usa o cliente do filtro global. Consulte estado, métricas, inventário, discos, rede, serviços e processos. Os indicadores mostram **OK, Atenção, Crítico / offline, Itens monitorados críticos e Notificações no período**. **Tela cheia** amplia o painel. O formato **16:9, 16:10, 21:9 ou Full** é salvo para a visão escolhida. Full usa a largura/altura disponíveis, sem resolução fixa.

Os oito painéis obrigatórios ficam fixos por padrão. Com permissão de edição, use **Editar layout** para arrastar e redimensionar, **Salvar layout** para gravar e **Descartar alterações** para voltar ao anterior; nada é gravado no banco antes de **Salvar layout**. O menu *Personalizar os oito painéis (tipo de gráfico, largura e altura)* é o modo avançado. O menu *Filtros de hosts* inclui ou exclui hosts por curingas `*` e `?`.

### Dashboards Personalizados

Selecione **Cliente do Dashboard** e a página **Grade** ou **Mapa**. Grade usa gráficos; Mapa usa planta/topologia e marcadores de itens monitorados. Os dados vêm dos agentes e da coleta SNMP autorizada.

Ative **Visualização rotativa** e **Tempo de rotação**: 10, 15, 30, 60, 120 ou 300 segundos. Percorre páginas habilitadas; sem páginas habilitadas usa as existentes. **Atualização automática** aceita desativada, 15 s, 30 s, 1 min, 2 min, 5 min e 10 min. A edição pausa a atualização automática.

**Painel em tela cheia** oculta a barra lateral, controles do Streamlit e rodapé da aplicação, mantendo transparente a área de fundo. Selecione formato 16:9, 16:10, 21:9 ou Full. Use **Sair da tela cheia** ou Escape. A proporção é salva por página. Na rotação, **Pausar Rotação** mantém o painel atual.

Para criar página, preencha **Nome da página**, **Tipo de página**, **Incluir na rotação** e **Tempo padrão**. **Ativar edição do layout e itens** trabalha com rascunho e bloqueio por dashboard. Em **Configurações da página**, altere nome, ordem, rotação e use **Guardar configurações no rascunho**.

Em Grade, **Adicionar qualquer item monitorado como gráfico** busca métricas, discos, serviços, processos, interfaces, plugins e OIDs já coletados. Também aceita entrada manual antes da primeira coleta. Defina título, gráfico, largura (2 a 12), altura (1 a 6) e limites Warn/Crit opcionais. **Adicionar painel pronto (modelos rápidos)** usa visualização, máquina e janela histórica em um seletor.

Em Mapa, **Imagem de fundo** aceita PNG, JPEG ou WebP até 4 MB. Em **Adicionar ou remover serviços monitorados**, escolha host, item e título. Arraste os marcadores e remova os desnecessários. A grade permite ajustar posições/tamanhos. Use **Salvar dashboard** para aplicar a cópia temporária; **Descartar alterações** conserva o painel anterior. **Excluir dashboard** exige confirmação permanente.

### Painel Geral e detalhes

**Painel Geral** mostra agentes e alvos SNMP autorizados (cliente do filtro global), estados, causas de Atenção/Crítico, cliente, página e período. Os indicadores **Hosts monitorados, OK, Atenção, Críticos, Offline e Sem dado** contam agentes e alvos SNMP com o mesmo critério de todas as telas, e o filtro **Filtrar por estado** usa os rótulos Atenção e Crítico. Ajuste itens do cartão, semáforos e limites. A ausência de nova coleta mantém os últimos dados até o prazo de offline; não significa que o host foi consultado agora.

**Detalhes da Máquina** usa o cliente do filtro global; logo abaixo do nome, o bloco **Estado atual** mostra o motivo de Atenção/Crítico/Offline com os itens que provocaram o estado, o detalhe e a ação sugerida. Ao escolher o agente, mostra o menu SCA (ver abaixo), o disco crítico e o painel ao vivo com CPU, RAM/swap, disco, rede, TCP, serviços, processos, inventário e eventos. Esconder o cartão reduz a exibição sem apagar histórico ou cadastro. **Dispositivos SNMP** escolhe alvo/coletor e apresenta sistema, interfaces, OIDs/MIBs, eventos e resultados. Equipamentos SNMP não executam plugins locais. Os alvos SNMP aparecem em *Painéis SNMP coletados por esta máquina* (do agente coletor) e na aba **Dispositivos SNMP**, que lista todos os alvos.

### Agentes, Chaves e SNMP

### Problemas ativos

Uma única tela para tudo o que está **CRIT**, **WARN** ou **UNKNOWN** no cliente do filtro global, com uma linha por item: selo de severidade, host e item, problema com a **ação sugerida**, duração, início, situação e ações. Os filtros **Severidade mínima**, **Situação** (*Não reconhecidos*, *Reconhecidos*, *Em manutenção*, *Todos*) e a busca por host, item, detalhe ou rótulo valem para a tela. A linha **"N aberto(s): X crítico · Y atenção · Z desconhecido · reconhecidos · ocultados"** resume o resultado e, abaixo da tabela, há o **Resumo por cliente** e a lista de **resolvidos** (últimos 7 dias, com **Exibir resolvidos**).

| Ação | O que faz |
|---|---|
| **Reconhecer** | Informa quem está tratando o item. As notificações ficam suspensas pelo prazo escolhido (até o item recuperar, 1 h, 4 h, 8 h, 24 h, 7 d ou 30 d) e o comentário vai para a auditoria. **Rever reconhecimento** libera o item. |
| **Manutenção** | Agenda uma janela para o host de origem do problema começando agora (30 min a 24 h). |
| **Abrir chamado** | Cria (ou reaproveita) o chamado do host/alvo ligado ao problema, com os mesmos critérios da integração automática. |
| **Ações em lote** | Marque os itens na coluna esquerda para **Reconhecer selecionados**, **Manutenção 1 h**, **Silenciar 8 h** ou **Limpar seleção**. |

Os problemas são gravados pelo próprio servidor a cada ciclo (tabela `monitoring_problems`): itens que voltam a OK são resolvidos automaticamente, itens ocultados por dependência aparecem com a etiqueta *Ocultado pela dependência de …* e não abrem chamado.

### Agendas de manutenção

Janelas de manutenção **pontuais** ou **recorrentes** (dias da semana e horário) por **cliente**, **host** ou **rótulo (tag)**, com nome, início e fim. Cada janela escolhe **Suprimir notificações**, **Excluir do SLA** e **Continuar coletando dados**. **Agendar manutenção** grava e **Cancelar** limpa o formulário; a lista mostra escopo, janela, estado (*Agendada*, *Em andamento*, *Encerrada*), notificações e SLA, com **Encerrar** e **Excluir**.

Logo abaixo, **Dependências (pai → filhos)** liga um host, cliente ou tag pai a hosts, clientes ou tags filhos. Enquanto o pai estiver em WARN/CRIT, os problemas dos filhos ficam *ocultados pela dependência*: sem notificação e sem abertura de chamado. Ciclos são recusados.

### Parâmetros efetivos, gráfico interativo e Meus gráficos

No detalhe da máquina, o menu **Parâmetros efetivos, Medidor de uso e previsão de tendência** mostra cada item numérico (CPU, RAM, swap, TCP, disco crítico e métricas dos plugins) com valor atual, WARN, CRIT, unidade, estado e uma barra de uso; a **previsão (14 dias)** indica a tendência por dia e quando o item deve atingir o CRIT. O menu **Gráfico interativo** combina várias séries com zoom, pausa da atualização, pontos fixados por clique e a tabela de mínimo/média/máximo. A subaba **Meus gráficos** (Dispositivos) salva gráficos combinados por cliente e janela, com **Editar** e **Remover**.

### SLA e disponibilidade

No fim da aba **Relatórios**, **SLA · disponibilidade por cliente e host** calcula, por período (hoje, 7, 30, 90 dias, mês atual ou personalizado), a disponibilidade de cada host (coletas dos itens; fallback pelas amostras de telemetria), o tempo **fora da meta** (WARN+CRIT), a manutenção excluída, os itens abaixo da meta e o pior item. Cada item só conta a partir da primeira observação. **Gerar PDF do SLA** produz o relatório A4 paisagem, destacando em vermelho os hosts abaixo da meta.

### Checks nativos, descoberta e regras (Administração)

Os **checks nativos do agente** ficam em **Agentes e SNMP → Modelos prontos Synapse → Checks nativos do agente** (a partir da 1.6.32; antes eram um menu separado na aba). Escolha a máquina com agente, veja o resumo (*N checks · N ativos · limite de 16 por máquina*), gerencie os existentes (**Ativo** e **Excluir check**) e use **Adicionar check nativo a esta máquina** logo abaixo, sem menus aninhados, com **Adicionar check** e **Cancelar** alinhados. Os checks rodam no próprio agente, sem script externo, e chegam pela política cifrada: **Backup** (idade do último arquivo), **Certificados** (dias para expirar, com nome SNI opcional), **Ping multi-alvo** (perda e latência) e **Listas de serviços obrigatórios** (por SO). Os resultados aparecem como *Synapse: Backup/Certificado/Ping/Serviços: <nome>*.

Em **Alertas e regras**, **Regras de limiar por cliente, host ou rótulo (padrão < máquina < regra)** elevam ou baixam a severidade de itens percentuais sem mexer no agente. A precedência é cliente < host < rótulo < item. O item pode ser escolhido na lista de **itens numéricos monitorados** (CPU, RAM, swap, TCP, todos os discos, discos e cada métrica numérica de plugins e scripts já reportados pelos agentes, como horas do último backup, dias do certificado ou perda do ping), sem precisar de regex: a regra vence o limiar da máquina e vale em todos os hosts que tiverem o item, e é ignorada nos demais.
**Regras de comportamento · severidade, notificações, chamados, SLA e saúde do host** (logo abaixo de Regras de limiar, só para quem pode editar a monitoração) mudam como o sistema trata um item sem mexer no agente: escolha quem a regra afeta (clientes, hosts, rótulos, categoria, SO/host/item por regex, tipo de item, estado de origem), quem fica de fora (exceções) e o que muda (tratar como OK, rebaixar para WARN, elevar para CRIT, notificar ou não, abrir chamado ou não, contar ou não no SLA e na saúde do host). Menor prioridade vence; **Simular** mostra o efeito para um host/item antes de salvar.
*Hosts e exceções acompanham o cliente escolhido:* em **Hosts (agente ou SNMP)** aparecem as máquinas com agente **e os alvos SNMP** do cliente filtrado no topo da Monitoração (ou de todos os clientes quando nenhum é escolhido); ao trocar os **Clientes** da regra, a lista de hosts e a legenda *N host(s) disponível(is): X com agente, Y SNMP* são refeitas só com os hosts desses clientes. Em **Exceto clientes** vale a regra pedida: sem cliente escolhido (*Select all*, = todos) aparecem todos os clientes para exceção; com **um único cliente**, a caixa fica desabilitada (*Indisponível com um único cliente selecionado*), porque excluí-lo esvaziaria a regra; com **mais de um**, só os clientes escolhidos aparecem. **Exceto hosts** segue a mesma lista filtrada. A regra pode mirar um alvo SNMP individual (`<id do coletor>|<nome do alvo>`), e o mesmo vale para as exceções.
**Habilitar ou desabilitar itens** lista todos os itens do host (agente ou SNMP) e o menu **Todos os itens monitorados deste host** traz a tabela completa com *Habilitado*, *Item monitorado*, *Estado atual* e *Origem* — inclusive Uptime, Load average, plugins, SCA e checks nativos. Marque *Habilitado* e clique em **Salvar itens**; o item entra ou sai das estatísticas, dos alertas e do SLA no próximo ciclo.

Em **Coleta e descoberta**, **Descoberta de itens · aprovação e retenção** cobre o que o antigo menu *Descoberta de serviços · aprovação* fazia (que foi removido): itens descobertos em **Monitorados**, **Não decididos** (novos, recém-instalados ou desligados), **Desaparecidos** (monitorados que sumiram da última coleta) e **Desabilitados**, por máquina; aceitar inclui o item na política, que chega ao agente na próxima telemetria. Itens desligados em *Habilitar ou desabilitar itens* não voltam para a fila de aprovação.

### Itens específicos de cada mudança de estado

Cada checagem do agente (CPU, RAM, cada partição, conexões TCP, cada serviço e processo monitorado, cada plugin e cada métrica de plugin fora do limite, cada regra SCA, cada CVE e cada disco SMART) gera um alerta com o **item específico**, o **valor/resultado informado pelo agente** e uma **ação sugerida** (ex.: *Partição /var (/dev/sda3): 93,0% usado ≥ limite crítico 90%* · *Serviço 'sshd': estado informado: failed* · *disks_ok=1 (crítico ≤ 2)*). As mensagens de alerta mostram o item e a ação sugerida logo abaixo. A seção **Itens que alteraram o estado da máquina** lista todos os itens em WARN/CRIT com as colunas Estado, Categoria, Item específico, Detalhe/resultado, Situação ("Mudou nesta coleta (entrou em WARN/CRIT)", "WARN → CRIT" ou "Desde <data/hora>") e Ação sugerida. Na aba **Histórico de Eventos**, cada transição mostra, na coluna *Itens que provocaram a mudança*, somente os itens que mudaram (itens novos em WARN/CRIT, que pioraram ou voltaram para OK — CRIT primeiro), e o menu **Itens específicos de cada mudança de estado** detalha uma linha por item com a transição (ex.: OK → CRIT, CRIT → WARN, CRIT → OK). Itens que permanecem no mesmo estado não aparecem como mudança. Os mesmos campos ficam no histórico (`telemetry_events.changes_json`), no banco de telemetria, criado na instalação nova.

**Avaliação de Segurança (SCA · CIS, SSG, STIG, HardeningKitty e vulnerabilidades)** (admin edita; outros perfis veem a pontuação) é organizada em abas. **Geral**: o agente 1.4.1 executa, de forma somente leitura, o catálogo CIS Nível 1 no Linux (52 regras) e no Windows (16 regras); o padrão é **1 execução por dia**; o administrador pode escolher **1, 2, 3, 4 ou 6 vezes por dia**, em intervalos iguais de 24/N horas, e vê o custo estimado de CPU para cada opção; a **janela horária preferida** (ex.: 01:00 às 05:00, no horário local de cada máquina, opcional, com atravessamento de meia-noite) agenda somente a primeira execução. As seguintes mantêm os intervalos uniformes mesmo fora da janela — por exemplo, 3 execuções iniciadas às 02:00 ocorrem às 02:00, 10:00 e 18:00. **Perfis de verificação**: ativa os catálogos adicionais (SSG CIS L1/L2 e DISA STIG para Ubuntu 22.04/24.04, Debian 12 e RHEL/Rocky 9; HardeningKitty STIG Windows 11 e Microsoft Security Baseline Windows 10/11/Server) e escolhe em quais categorias de máquina (Servidor, Desktop, Notebook, Firewall, Roteador, NAS, VM, Outro) cada perfil vale; o servidor envia ao agente somente os perfis selecionados e aplicáveis. **Catálogos e atualizações**: versões com changelog, aprovação/rejeição, rollback, exportar/importar bundle assinado (HMAC-SHA256), feed HTTPS opcional; o servidor atualiza mensalmente (padrão) e aplica automaticamente regras CIS suportadas de fontes oficiais allowlist, mantendo versões, changelog e rollback. O feed CISA KEV é atualizado diariamente; CVEs exploradas conhecidas sobem a CRIT. Bundles externos continuam sujeitos à aprovação configurada. **Verificar agora** antecipa a sincronização. O agente permanece somente leitura, sem remediação ou ação remota. **Conformidade (CIS Controls v8)**: relatório por subcontrole (1.1 a 18.x) por máquina e cliente, com CSV. **Vulnerabilidades (CVE)**: ativa o inventário de pacotes do agente com frequência selecionável de **1, 2, 3, 4 ou 6 vezes por dia** (intervalos iguais; janela preferida só para a primeira execução), consulta OSV no servidor e cruza diariamente com CISA KEV, gerando itens `VULN [CVE] pacote`. Falhas do feed não apagam achados anteriores; o agente não toma ação. **Exceções e ajustes**: exceções e ajustes por máquina para todos os perfis. Opções: aprendizado de comportamento (valores vistos em execuções consecutivas viram exceções aprendidas), execuções consecutivas para aprender, dias de retenção da observação, sistemas avaliados, "Falhas elevam o estado da máquina" e "Notificar e abrir chamados". No mesmo painel: pontuação por máquina, exceções (aprendidas ou manuais: reativar, desativar, marcar obsoleta, remover) e ajustes de regras por máquina (ativar/desativar e trocar CRIT/WARN). Na aba **Detalhes da Máquina**, a ordem é **cliente do filtro global** → **Selecione a máquina** → *Resultados da coleta SCA desta máquina · Avaliação de Segurança (CIS Nível 1)* (menu recolhível) → restante. A legenda mostra os perfis executados (ex.: "Perfis: CIS L1 Linux, SSG CIS L2 Ubuntu 22.04"); o menu traz também o submenu **Vulnerabilidades conhecidas (CVE) desta máquina** (contagem por severidade, CVE, pacote, versão, CVSS e correção) e os itens avaliados fora dos perfis. O menu SCA mostra o resumo na legenda, as caixas de alerta SCA no submenu **Mensagens de alerta da coleta SCA** e a pontuação, as falhas com detalhe e valores observados, o botão **Reconhecer** (mantém OK até o detalhe mudar), **Criar exceção manual**, itens não avaliados, itens em conformidade e o comportamento observado. Detalhes, catálogo completo, dependências por sistema operacional e custos: [AVALIACAO_SEGURANCA_SCA.md](AVALIACAO_SEGURANCA_SCA.md).

Filtre cliente e máquina. A ficha expansível mostra UUID, fingerprint, geração da chave, estado, último contato e histórico de revogação. **Habilitar / Gerar token de pareamento** fornece token único ao instalador; copie-o agora e não o compartilhe.

**Tipo de máquina monitorada** separa em dois menus drop/down **Máquinas com agente** e **Dispositivos SNMP** (exibido quando o cliente tem os dois tipos); ao clicar num alvo SNMP em *Painel SNMP coletados por esta máquina* o tipo muda para Dispositivos SNMP automaticamente. No modo **Dispositivos SNMP** não há alvo aberto direto: cada alvo do cliente (e, com o filtro de cliente, de todos os clientes) aparece como um drop/down fechado com cliente, nome, IP, coletor e estado (OK/WARN/CRIT), e o administrador abre apenas o dispositivo que deseja configurar; **Cadastrar alvo SNMP** continua no mesmo lugar. **Salvar política e regras de monitoramento** configura intervalo, **Offline após (minutos)**, **CPU/RAM/Disco Warn e Crit**, **TCP Warn/Crit**, serviços críticos e processos obrigatórios. Em **Habilitar ou desabilitar itens**, marque CPU, RAM, Discos, TCP, Rede, Serviços e Processos. Selecione serviços Linux/Windows e discos, com severidade/limites por item. A tabela **Regras por item monitorado (habilitar/desabilitar e limiares WARN/CRIT)** lista cada item numérico do host: CPU, Memória RAM, Conexões TCP, Swap e cada métrica dos plugins reportados. Desmarcar **Habilitado** remove o item dos alertas, das estatísticas e do inventário (o agente segue coletando, mas o item não conta no estado do host); reabilitar faz o item voltar na próxima telemetria. **Warn/Crit** vazios usam o limiar do próprio check; **Crit menor que Warn** inverte a regra e alerta quando o valor fica **abaixo** do limite (ex.: espaço livre, certificado dias restantes). Os alvos SNMP têm a mesma tabela em **Habilitar/desabilitar itens e thresholds** do painel de cada alvo. A política é entregue cifrada no próximo contato.

**Como ler os limiares:** só **Warn** preenchido alerta quando o valor for **maior ou igual** (ex.: CPU Warn 80 → WARN a partir de 80%). **Warn 5 e Crit 0** é limiar **mínimo**: CRIT quando o valor for **menor ou igual** a 0 (ex.: `reboot_required` = 0, `av_enabled` = 0). Deixe a célula **vazia** para não alertar por aquele limiar. O servidor 1.6.17 ignora zeros gravados por engano (fonte do falso alerta de Windows Update) e o agente 1.6.4 envia a direção de cada métrica, então os alertas seguem os limites reais do check. No Windows, o agente 1.6.5 deixou de mostrar "Logs de segurança indisponíveis: falha de leitura ou permissão" quando simplesmente não houve evento no período, e o plugin **Synapse: Windows Antivirus** (agente 1.6.4) cobre Defender, Sophos, Bitdefender, Kaspersky, ESET, CrowdStrike e SentinelOne. No painel do agente, o menu **Biblioteca de MIBs específicas por equipamento** importa modelos prontos, cadastra perfis de MIB e exclui perfis já criados, com os botões alinhados às caixas.

Os modelos prontos da Biblioteca MIB incluem agora NAS **Synology** (discos/RAID), NAS **QNAP** (CPU, memória, temperatura, discos e status dinâmico de volume), servidores **Dell PowerEdge/iDRAC** e **HPE ProLiant/iLO**, switches **Aruba ProVision/PVOS**, e perfis portáveis para **BRIDGE/Q-BRIDGE/LLDP** e sensores/inventário **ENTITY-MIB/ENTITY-SENSOR-MIB**. A lista é uma seleção de OIDs de leitura; importar não garante que todos existam no modelo ou firmware instalado. Habilite SNMP no equipamento e confira suporte/versão no MIB do fabricante, principalmente no QNAP (baixe `NAS.mib` no próprio NAS), HPE/iLO e ArubaOS-CX. Não use escalas de sensor sem combinar valor, tipo, escala e precisão. Cada operação WALK continua limitada a 64 resultados no agente; evite cadastrar raízes empresariais amplas. Perfis prontos permanecem compatíveis com o fluxo existente de política SNMP cifrada entregue aos agentes. Fontes: [guia Synology](https://global.download.synology.com/download/Document/Software/DeveloperGuide/Firmware/DSM/All/enu/Synology_DiskStation_MIB_Guide.pdf), [guia QNAP](https://docs.qnap.com/operating-system/qts/5.1.x/en-us/downloading-the-snmp-mib-AAB5A006.html), [guia Dell iDRAC](https://dl.dell.com/topicspdf/repostidrac93_en-us.pdf), [orientação HPE MIB/iLO](https://support.hpe.com/hpesc/public/docDisplay?docId=sf000118106en_us&docLocale=en_US), [OIDs HPE Aruba](https://networkingsupport.hpe.com/article/Switches/oids-for-pvos-and-os-cx-health-status), e padrões [RFC 3433](https://www.rfc-editor.org/rfc/rfc3433), [RFC 4133](https://www.rfc-editor.org/rfc/rfc4133), [RFC 4188](https://www.rfc-editor.org/rfc/rfc4188) e [RFC 4363](https://www.rfc-editor.org/rfc/rfc4363).

**Monitoramento API REST** é uma subaba de **Modelos prontos Synapse**, no painel de agentes: cria, edita e remove verificações HTTP locais nos hosts com agente. O antigo menu de checks DNS/TCP/TLS/HTTP/SSH foi removido. Não existe esse menu de verificação de alvo nesta distribuição.

Use **Modelos prontos → Criar / editar script** para revisar o código, nome, SO, interpretador e cache. Revise e marque explicitamente a ciência de execução **localmente no host, sem sandbox, com os privilégios do serviço**; salve o script. A triagem antimalware é executada antes da entrega e registra ocorrências. Atribua em **Atribuir aos agentes e gerenciar**, somente às máquinas necessárias. Não execute scripts no servidor como teste e não presuma que triagem ou assinatura garantem segurança.

**Descoberta de itens · aprovação e retenção** mostra novos itens como pendentes. Aprove/rejeite selecionados; órfãs podem ser retidas sem apagar histórico. Novos itens não são ativados automaticamente. Os itens aprovados tornam-se opções dos dashboards e da política.

### Regras de notificação e manutenção

Escolha escopo cliente, todos os clientes autorizados ou global quando admin. Habilite envio Telegram/e-mail e configure conta, destinatários e limites de envio. **Enviar alerta de teste agora** verifica o canal sem esperar uma falha real.

Crie regra por **host**, **item monitorado** ou **SNMP**, com nome, clientes/hosts, tags e expressão de host. Selecione vários itens. Cada regra recebe **ID de cinco dígitos**, visível na lista. Defina **Imediato**, **Agrupar por quantidade** (2 a 500), **Agrupar durante janela de tempo** (5 a 3.600 segundos), ou **Agrupar por quantidade e tempo**. O lote mostra só a última notificação e informa primeira/última ocorrência, quantidade e resumo; não repete todas as mensagens individuais. Somente transições de estado geram aviso novo. O **cooldown** (padrão 15 minutos) vale para todas as transições, inclusive a recuperação, e evita que o mesmo aviso seja enviado duas vezes. Cada lote é marcado como entregue antes do próximo ciclo; um envio já concluído nunca é repetido, mesmo que o estado da fila se perca.

**Fila de notificações (administrador):** *Limpar notificações repetidas* remove os avisos ainda não enviados que repetem o mesmo host/coletor, alvo e estado, mantendo o mais recente. *Limpar todas as notificações pendentes (apenas administrador)* remove todos os avisos que aguardam envio, repetidos ou não. Nenhuma das duas ações apaga o histórico de transições nem os chamados; ambas exigem confirmação e ficam registradas na auditoria.

Uma regra pode ser silenciada, ativa/inativa e abrir/fechar chamados quando a integração global permite. **Dependências** suprimem regra enquanto predecessora está em alerta; ciclos são rejeitados. **Flapping** configura janela e transições para supressão. Regras salvas são editáveis e podem ser excluídas em lote com confirmação. Tags dinâmicas incluem hosts cadastrados futuramente.

**Janela de manutenção** desativa envios no intervalo, sem apagar os estados visíveis. **Integração de chamados automáticos** escolhe tipos permitidos; abre em WARN/CRIT e fecha o chamado correlacionado quando o mesmo alvo volta a OK. A abertura manual da janela de manutenção é independente da manutenção do banco, que controla a restauração.

### Atualização, chaves, testes e downloads

**Solicitar atualização segura** requer confirmação e agente conectado com release compatível. O agente valida integridade e atualiza o executável preservando identidade e `config.json`; o pedido pode ser cancelado antes do próximo contato. Somente administradores veem também **Atualizar todos os agentes**, logo abaixo do filtro global de cliente e antes do seletor de máquinas: com um cliente escolhido (ou Todos os clientes), ele enfileira o release publicado para todos os agentes elegíveis de uma vez, depois da caixa de confirmação. Operadores com permissão de editar na monitoração atualizam cada agente individualmente. Cada agente ainda valida a política assinada, o caminho, o tamanho e o SHA-256 antes de trocar o executável. **Revogar chave agora** invalida imediatamente. **Revogar e refazer negociação** gera nova identidade/token para reinstalação. Teste SNMP acompanha o pedido e confirma o resultado enviado pelo coletor.

**Agentes** é a aba de downloads por SO/arquitetura, versão e checksum. Downloads oficiais são distintos da configuração da coleta. Use arquitetura correta e verifique integridade.

### Comandos do agente na linha de comando

Os comandos abaixo rodam na máquina monitorada. No Linux o executável fica em `/usr/local/bin/synapse-agent`, o serviço systemd chama-se `SynapseAgent` e o arquivo padrão é `/etc/synapse-agent/config.json` (`sudo` é necessário para ler a configuração). No Windows use `C:\ProgramData\SynapseAgent\synapse-agent.exe` com `C:\ProgramData\SynapseAgent\config.json`; no macOS o padrão é `/Library/Application Support/SynapseAgent/config.json`.

| Comando | O que faz |
|---|---|
| `synapse-agent help` | Mostra a ajuda com todos os subcomandos. |
| `synapse-agent version` | Versão e sistema/arquitetura do executável. |
| `synapse-agent enroll --server URL --token TOKEN` | Pareia a máquina usando o token gerado no painel. |
| `synapse-agent status` | Configuração, estado do pareamento, **Último envio aceito** e **Último erro de envio**. |
| `synapse-agent once` | Faz uma coleta e um envio imediatos, mostrando o erro exato devolvido pelo servidor. |
| `synapse-agent run` | Executa o laço do agente (usado pelo serviço; normalmente não é chamado à mão). |
| `synapse-agent checks results [--json]` | **Lista todos os itens monitorados localmente**: tipo, nome, origem, estado, duração e valor da última coleta, incluindo plugins, SCA, vulnerabilidades (CVE), SNMP e REST. |
| `synapse-agent sca rules` / `synapse-agent sca run [--save]` | Regras aplicadas (todos os perfis ativos) e execução manual do SCA sem alterar a máquina. |
| `synapse-agent snmp list` | Alvos SNMP locais e alvos recebidos do servidor. |
| `synapse-agent snmp test --host IP` | Teste SNMP único, sem salvar o alvo nem criar amostras. |
| `synapse-agent snmp add --name NOME --host IP` | Cadastra um alvo SNMP local (modo híbrido). |
| `synapse-agent snmp remove --name NOME` | Remove um alvo SNMP local. |
| `synapse-agent plugins list` | Plugins remotos sincronizados e se a execução está autorizada. |
| `synapse-agent plugins mode --allow-remote=true\|false` | Remove ou reativa o bloqueio local de plugins remotos. |
| `synapse-agent install-service` / `uninstall-service` | Instala ou remove o serviço nativo (systemd, Windows Service, launchd). |
| `synapse-agent start-service` / `stop-service` | Inicia ou para o serviço. |

Parâmetros opcionais (`synapse-agent <comando> -h` mostra todos):

- `enroll`: `--interval 60|120|180|300`, `--ca-cert /caminho/ca.pem`, `--config PATH`, `--plugins-dir DIR`, `--allow-remote-plugins`, `--interactive` (pergunta os dados ausentes). `--insecure` foi removido.
- `status`, `once`, `run`, `checks results`, `snmp`, `plugins`: `--config PATH` (e `--json` em `checks results`).
- `snmp test`: `--port 161`, `--version v1|v2c|v3`, `--community`, `--v3-user`, `--v3-level noAuthNoPriv|authNoPriv|authPriv`, `--v3-auth-proto MD5|SHA|SHA256|SHA512`, `--v3-auth-pass`, `--v3-priv-proto DES|AES|AES192|AES256`, `--v3-priv-pass`, `--name`.
- `snmp add`: as mesmas credenciais do `snmp test`, mais `--oids nome=oid,nome2=oid2` e `--allow-local-snmp=true|false`.
- `snmp remove`: `--name NOME`.

Exemplos de diagnóstico no Linux:

```bash
# Item monitorados da última coleta
sudo /usr/local/bin/synapse-agent checks results --config /etc/synapse-agent/config.json
# Ver o erro exato de comunicação com o servidor
sudo /usr/local/bin/synapse-agent once --config /etc/synapse-agent/config.json
# Log do serviço
sudo journalctl -u SynapseAgent -n 50 --no-pager
# Relógio do host (o servidor tolera até 5 min de diferença)
timedatectl status
```

No servidor: `date -u` para comparar o relógio e `sudo journalctl -u synapse-admin.service --since "-15 min" --no-pager | grep -iE 'agent_ingest_rejected|ingest'` para ver o motivo das rejeições. Agente com `Estado: ATIVO` no cliente e OFFLINE no painel indica envio recusado: consulte [Agente offline no painel](AGENTE_OFFLINE_E_DIAGNOSTICO.md).

## CRM e Propostas

**CRM** apresenta **Oportunidades** e **Propostas** conforme permissões. Oportunidades registra cliente, contato, título, valor estimado, etapa, probabilidade, previsão e observações. A movimentação comercial é manual; não cria fatura automaticamente.

Em Propostas, use **Criar proposta** ou **Gerenciar propostas**. Informe cliente/oportunidade, título, texto, itens/serviços, valores, condições e validade. **Modelos de proposta** armazenam conteúdo reutilizável. O link público de consulta/aceite usa `PUBLIC_APP_URL` quando configurado em HTTPS. O cliente consulta e aceita pelo link; o retorno é registrado no CRM. Enviar por e-mail é ação separada de gerar o link.

## Financeiro — sete abas

Financeiro é **rascunho e acompanhamento manual**: não emite NFS-e automaticamente, não confirma emissão fiscal, não cobra clientes e não faz baixa bancária automática. `view` permite consulta; `full` permite edição, importação e conciliação.

1. **Faturas e NFS-e** contém **Cadastrar nova fatura/NFS-e**, **Visualizar cadastradas** e **Editar/remover cadastradas**. Preencha cliente, descrição/serviço, valor, vencimento, forma de pagamento, estado e dados fiscais aplicáveis. Estados: Rascunho, A emitir manualmente, Emitida, Paga e Cancelada. Emissão e estado são conferência manual, não comprovação técnica de emissão.
2. **Contratos e cobranças** consulta contratos, valor mensal, vencimento e clientes contratuais; permite geração manual e acompanhamento de cobranças. O dia mensal dispara alerta de emissão, sem cobrança bancária.
3. **Entradas e saídas** registra lançamentos com cliente, data, descrição, valor, tipo e meio de pagamento. Edite com bloqueio e remova com confirmação. Não remova registros já conciliados.
4. **Importar OFX** aceita OFX 1.x/2.x até 10 MB, no máximo 50.000 transações únicas. FITID é obrigatório para evitar duplicação. Revise cliente/conta/categoria/destinatário; a mesma transação não deve ser importada duas vezes.
5. **Reconciliação** associa transação importada a fatura/lançamento com **valor exato ao centavo** e saldo restante compatível. É conferência humana, não baixa bancária automática. Desfaça a conciliação antes de alterar, cancelar ou diminuir abaixo do valor já conciliado.
6. **Meios de pagamento** cadastra, edita e ativa/inativa nomes usados nos formulários de clientes/faturas. Não integra processadores de pagamento.
7. **Relatórios financeiros** filtra cliente, período e estado para consultar faturas, lançamentos, valores e recebimentos registrados. Exporte para conferência; não substitui extrato bancário.

## Relatórios

**Relatórios** oferece visões de clientes, máquinas, contratos, atividades e chamados conforme `can_access_reports`. A **atividade do cliente** é ordenada por data e hora, não pela máquina ou pela ordem de inserção, e por padrão vai da mais antiga para a mais nova. No bloco do período há a opção **Ordem das atividades**: *Mais antigas primeiro (padrão)* ou *Mais recentes primeiro*, esta apenas quando o usuário escolhe. A ordem escolhida aparece no resumo do PDF. Filtre cliente/período e as opções de atendimento disponíveis.

O PDF usa empresa, título e logo configurados em **Minha empresa**, com data/hora do servidor e páginas. Logo PNG/JPEG é redimensionado e normalizado. **Relatórios de Monitoração** apresenta inventário, métricas e estados permitidos, com versão filtrada para contas de painéis.

**Relatórios SCA de segurança** ficam no mesmo seletor **Tipo de relatório de monitoração** da aba **Relatórios de Monitoração**: *SCA — Avaliação de Segurança por Cliente (CIS)*, *SCA — Avaliação de Segurança de todas as máquinas* (com filtro de cliente opcional) e *SCA — Conformidade por controle CIS Controls v8*. O PDF traz o resumo por máquina da última avaliação (perfil, conformidade, OK, críticas, alertas, não avaliadas, estado geral, exceções ativas e se o resultado conta na saúde do host), as verificações com pendência ordenadas com críticas primeiro e a **Recomendação da solução** de cada regra, a conformidade por controle CIS v8 (todas as máquinas e detalhe por máquina) e o histórico das avaliações do período escolhido. O histórico não repete dados: cada avaliação e cada resultado (mesmo em dias diferentes) aparece uma única vez, e o título mostra apenas a quantidade de registros realmente existentes no período. O escopo respeita os clientes permitidos ao usuário.

## Minha empresa

**Configurações → Minha Empresa** (somente administrador) mantém nome fantasia, razão social, CNPJ, inscrições, regime, descrição de serviço, contato, e-mail, telefone, WhatsApp, site, endereço e observações. Defina **Título de relatório** e envie **Logo** PNG/JPEG. Salve separadamente para persistir cadastro e identidade visual dos relatórios.

## Configurações — submenus e operações

O menu **Configurações** aparece na ordem abaixo. Operador e visualizador veem apenas **Licenças** e **Personalizar Interface**.

1. **Minha Empresa** (somente administrador) — dados da prestadora e identidade visual dos PDFs.
2. **Usuários** — contas, perfis, permissões, MFA e redefinição de senha.
3. **Certificados HTTPS**, **Auditoria**, **Email do sistema**, **Chamados por Email**, **Campos e respostas dos Chamados**, **Configuração do Telegram**, **Notificações internas dos Chamados** e **Backup e Restauração** (somente administrador).
4. **Personalizar Interface** — tema e paleta por usuário.
5. **Licenças** — licenças de terceiros e link para o código-fonte.

### Usuários

Crie/edite usuário, nome, senha, perfil, ativo/inativo, e-mail, Telegram e permissões. **Redefinir MFA** revoga sessões e exige novo cadastro; **Isentar da exigência de MFA** registra exceção administrativa. Para evitar bloqueio da própria conta, peça a outro admin para redefinir seu MFA.

Módulos controlam consulta/edição: clientes, máquinas, acessos, chamados, monitoração, financeiro, CRM, propostas e relatórios. Flags independentes autorizam exclusões, revelação de senhas, alertas financeiros e registro de atividade em chamado. **Restringir clientes** limita os registros ao escopo selecionado, inclusive dashboards/relatórios/chamados/finanças. **Dashboard_viewer** é modo somente painéis. **Não deslogar por ociosidade** só se aplica quando marcado junto. Tempo máximo ocioso: 5, 10, 15, 20, 25, 30 ou 35 minutos.

### Certificados HTTPS e Auditoria

**Certificado HTTPS** apresenta certificado utilizado, validade, algoritmos e verificações da instalação, com orientação de caminhos do servidor. Não substitui validação DNS, confiança do domínio ou inspeção do proxy.

**Auditoria** filtra usuário/evento, mostra até 5.000 registros na consulta e exporta o resultado em PDF. A política preserva cinco anos. **Expurgar auditoria com mais de 5 anos** remove somente além do prazo e grava a operação em transação; não limpa os eventos recentes.

### Email do sistema e assinaturas

**Email do sistema** tem uma única tela de configuração, com várias **contas SMTP** guardadas no PostgreSQL (credenciais cifradas). O menu drop/down **Contas SMTP e ativação** lista todas as contas em uma tabela: **Ativa** (o administrador marca ou desmarca para ligar ou desligar a conta nos envios), nome, e-mail, nome do remetente, autenticação e usuários atribuídos. Logo abaixo, a linha *X de Y conta(s) ativa(s)* mostra quantas contas estão em uso; sem nenhuma conta ativa, os envios por e-mail do sistema ficam desligados. Para criar ou editar, escolha **Nova conta** ou uma conta existente em **Conta para criar ou editar**: nome da conta, endereço remetente/usuário, nome do remetente (nome exibido a quem recebe), servidor, porta, segurança (TLS/STARTTLS), autenticação e usuários (vazio = **Todos**). Autenticação SMTP: **Senha/token de aplicativo**, **OAuth2 genérico**, **Microsoft 365 (OAuth2)** e **Google (OAuth2)**; Microsoft 365 e Google preenchem servidor, porta 587, STARTTLS, URL do token e escopo padrão (smtp.office365.com · login.microsoftonline.com/common · outlook.office.com/SMTP.Send offline_access; smtp.gmail.com · oauth2.googleapis.com/token · mail.google.com/ offline_access), e o administrador informa apenas client ID, client secret e refresh token; a tela mostra os passos para obter o refresh token em cada provedor. **Validar configuração** testa a conexão e a autenticação sem enviar mensagem; **Enviar e-mail de teste** envia uma mensagem real pela conta escolhida em **Conta para enviar o teste** para o **Destinatário do teste**. Contas podem ser removidas pelo administrador. Se o envio de um aviso ao cliente falhar, a tela mostra o motivo (ex.: *o servidor recusou o destinatário (código 550)*, *nenhuma conta SMTP ativa para este usuário*, *a conta SMTP é diferente da conta de recebimento de chamados*). O envio de avisos e respostas usa a mesma conta ativa escolhida em **Email do sistema**; a resposta ao cliente exige que a conta SMTP seja a mesma conta de recebimento de chamados por e-mail. Os envios (notificações do sistema, propostas, atividades e respostas de chamados, monitoração e o processo `ticket_worker`) usam sempre uma conta **ativa**: primeiro a atribuída ao usuário, depois a de **Todos**. Se a conta atribuída for desativada, o envio cai para a próxima conta ativa compatível.

**Assinaturas por usuário** incluem nome, cargo, organização, telefone, e-mail, texto e imagem PNG/JPEG/GIF/WebP até 4 MiB. A imagem é incorporada em alternativa HTML. Não use HTML ou SVG executável como assinatura.

### Chamados por Email

Configure provedor, nome, estado, host IMAP, porta, pasta, usuário e senha/OAuth2. Google, Microsoft 365 e OAuth2 genérico usam os dados do provedor. **Intervalo de importação** aceita **2, 5, 10, 15 ou 20 minutos**. O worker roda junto com o servidor; valide a caixa e habilite após conferir credenciais.

A leitura inicial é somente leitura. Após persistir, marca mensagens processadas como lidas e as move para **Chamados Processados** quando o servidor oferece operação segura. Cada ciclo processa até 100 mensagens recentes e deduplica por caixa/Message-ID. **Sincronizar agora** acessa a caixa real e exige confirmação.

**Regras de classificação automática** (seção "Regras de classificação automática por cliente", somente administrador) combinam de 1 a 10 critérios de remetente/assunto/corpo — exatos, trechos literais ou regex restrita. Com mais de um critério, escolha **Todos os itens (E)** ou **Qualquer item (OU)**. Depois de **Adicionar regra** ou **Cancelar e limpar campos** o formulário é limpo. Todas as regras ativas são avaliadas; se apontarem para clientes diferentes, o chamado fica **Ambígua** para triagem manual. Os prefixos RE:/FW:/FWD:/ENC:, etiquetas [..] e "Atualização do chamado #N:" do assunto são ignorados na comparação de assunto. Quando nenhuma regra corresponde, o sistema usa os domínios cadastrados no cliente (e o Reply-To, quando o From vem de formulário) para classificar; só fica para triagem manual o que não tiver associação segura. O **ID no assunto** ajuda a reconhecer respostas/threads; a associação automática usa remetente e único atendimento aberto, evitando ambiguidades, e as regras só valem para mensagens que podem abrir novo chamado.

Referência completa de cada campo (o que preencher em e-mail, domínio, assunto, corpo e regex, exemplos prontos e erros comuns): [REGRAS_CLASSIFICACAO_CHAMADOS.md](REGRAS_CLASSIFICACAO_CHAMADOS.md).

### Campos e respostas dos Chamados

Crie campos com nome/chave, rótulo, tipo, obrigatoriedade, opções e estado. **Campos encadeados** dependem do campo pai e das opções disponíveis. O chamado conserva as respostas como snapshot; alterar opções depois não reescreve registros antigos.

O expander **Importar modelo de campos recomendado** cria, com confirmação e registro na auditoria, a hierarquia **Tipo de suporte › Sistema ou serviço › Componente › Evento ou sintoma** do documento de recomendações (TI, Comercial, Financeiro e Administrativo, sempre com a opção **Outro** no fim de cada ramo) e, se marcado, os campos independentes Tipo de ocorrência, Origem do chamado, Impacto, Urgência, Ambiente, Reincidente (30 dias) e Aguardando terceiro. Depois da importação os campos são editados, desativados ou removidos como qualquer campo criado manualmente; importar de novo só completa o que faltar. No chamado, cada nível aparece ao escolher o anterior, mostra o nome do campo derivado (↳) e, se o próximo campo não aparecer, o sistema explica qual opção superior deve ser ligada. Campos raiz sem dependentes ficam em **Campos complementares sem dependência**.

**Campos** só podem ser removidos quando não tiverem dependentes: remova primeiro os campos filhos, na ordem inversa da criação; a remoção apaga as opções e os valores gravados nos chamados para o campo e fica na auditoria. **Respostas prontas** têm nome, texto e modelo ativo; edite/remova com confirmação. A tela é exclusiva do administrador. **Padrões de sugestão manual** escolhem resposta, status, forma e causa. Somente sugerem texto editável, sem envio automático. A retenção de chamados oferece **6 meses, 1 ano, 3 anos, 5 anos e 10 anos**, desabilitada por padrão; só remove com política habilitada e criação/última atualização anteriores ao corte.

**Criar modelos padrão** cria Cancelado, Finalizado com Sucesso, Pendente e Transferido, já sugeridos pelos status Cancelado, Resolvido, Em andamento e Em triagem. No chamado aberto, o bloco **Classificação do chamado** mostra os campos encadeados nível a nível (com a seta ↳ nos níveis dependentes): cada nível aparece após a escolha do anterior e trocar um nível limpa os níveis abaixo; **Salvar classificação** grava o caminho (ex.: `Incidente › Rede › Firewall`) no histórico e avisa quando há chamados semelhantes resolvidos nos últimos 15 dias. Detalhes e a tabela de variáveis em [CAMPOS_ENCADEADOS_E_MODELOS_DE_CHAMADOS.md](CAMPOS_ENCADEADOS_E_MODELOS_DE_CHAMADOS.md).

Variáveis dos modelos (substituídas no envio e na pré-visualização): `[chamado]` número do chamado; `[assunto]` assunto do chamado (o do e-mail de abertura); `[solicitante]` nome do solicitante; `[email_solicitante]` e-mail do solicitante; `[cliente]` cliente; `[maquina]` máquina; `[status]`, `[prioridade]`, `[categoria]` (classificação encadeada) e `[resolucao]` (descrição do chamado). Exemplo: `Seu chamado com o Assunto: [assunto] e número: #[chamado] foi finalizado com sucesso.`

### Configuração do Telegram

Mantenha bot, chat/destinatários, estado, credenciais e teste. Os IDs numéricos são informados nas mensagens. Alertas de monitoração e avisos de chamados selecionam a configuração. Teste valida apenas o canal; acessos e conversas precisam estar autorizados.

### Notificações internas dos Chamados

Defina usuários e eventos de criação, alteração, atribuição e andamento, com canais e-mail/Telegram. **Alertas financeiros** também dependem de permissão na ficha do usuário. Os alertas da barra lateral têm leitura por conta e não disparam e-mails sozinhos.

### Backup e Restauração

Crie **backup PostgreSQL criptografado** com senha dedicada e limite de armazenamento. Inclui `app` e `telemetry`. Programe backup automático, frequência/intervalo e retenção; acompanhe última execução, próxima execução e espaço. Guarde senha/chave fora do servidor.

**Restaurar um backup** requer **Manutenção habilitada**, arquivo `.enc` e senha original. Confirme a substituição indicada no fluxo. A restauração substitui os dados; não restaura um cliente isolado. **Recriar banco** exige digitar **RECRIAR** e é destrutivo, para instalação/testes controlados. Não use produção para testes. A distribuição é para instalação nova e não inclui conversão de bancos legados.

### Personalizar Interface e Licenças

**Configurações → Personalizar Interface** permite **Tema** e **Paleta de cores**. A interface usa fonte base 10% maior (17,6 px) para leitura. Nos temas escuros, os botões de destaque (botão ativo do menu, **Cadastrar**, **Salvar** e demais ações primárias) usam um tom próprio de fundo com texto branco e contraste mínimo de 4,5:1 (WCAG AA) em todas as paletas; hover escurece o tom em 15%. **Salvar personalização no meu perfil** persiste a preferência. Não concede direitos nem altera cadastros.

Operadores e visualizadores (inclusive o visualizador de painéis) veem no menu **Configurações** apenas **Personalizar Interface** e **Licenças**; os demais itens, incluindo campos e respostas dos chamados, ficam restritos ao administrador.

**Licenças** mostra licença principal **GNU AGPL-3.0**, avisos/dependências de terceiros, documentos e link do código-fonte público. Use o catálogo e o texto integral para auditoria da distribuição.

## Sessão, bloqueios e diagnósticos

**Sair** apaga sessão/cookie, libera os bloqueios daquela sessão e retorna ao login. Sessão ociosa expirada exige login novo, com MFA quando aplicável. Só uma sessão edita cada registro. O abandono de edição é configurável de 1 a 15 minutos; após perder o bloqueio, cancele e reabra o formulário.

Distinga **auditoria da aplicação**, **logs diagnósticos de sessão/API** e **eventos de segurança do host**. Não apague arquivos de log, backup ou fila do agente por impulso. No servidor, consulte `session_control.log`, `session_cookie_gateway.log`, `agent_api.log` e, quando houver erro de ingestão, `agent_ingest_errors.log` em `/var/log/synapse-admin`; use `SYNAPSE_LOG_DIR` quando configurado e os fallbacks do aplicativo. Antes do suporte, confira permissões, escopo, conta ativa, horário de coleta, política, TLS e saída de rede. Nunca compartilhe tokens, chaves privadas, senhas ou conteúdo sensível de `config.json`.
