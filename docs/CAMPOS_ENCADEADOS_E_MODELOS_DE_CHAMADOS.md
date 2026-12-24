# Campos encadeados e modelos de resposta dos chamados

A funcionalidade oferece campos de seleção configuráveis, dependência entre campos/opções e modelos reutilizáveis de resposta ao solicitante. A configuração fica separada da classificação automática de e-mails.

O schema completo é criado automaticamente no primeiro boot do sistema, junto com os demais objetos dos chamados. Esta distribuição não inclui scripts de migração histórica nem atualiza bancos de versões anteriores.

## Configuração administrativa

Em **Configurações → Campos e respostas dos Chamados**, administradores podem criar campos de seleção, indicar um campo superior, definir obrigatoriedade e ordem e cadastrar opções. Para campos subordinados, cada opção aponta para a opção específica do campo superior. Somente administrador acessa esta tela; operador e visualizador veem apenas Personalizar Interface e Licenças no menu Configurações.

Na seção **Remover campos de chamado**, só aparecem os campos sem dependentes. Um campo com campos filhos precisa que os filhos sejam removidos antes, na ordem inversa da criação (o mais recente primeiro); a tela lista quais campos ainda bloqueiam cada campo pai. A remoção exige confirmação e apaga também as opções do campo e os valores gravados nos chamados para ele; o restante do chamado (comentários, anexos, timeline) não muda e a ação é registrada na auditoria (`DELETE_TICKET_CUSTOM_FIELD`, com a quantidade de chamados afetados). Modelos de resposta ao solicitante podem ser removidos no expander do modelo, com a caixa **Confirmo remover este modelo**.

Ao salvar, o sistema preserva o nome do campo, rótulo e valor da opção em `ticket_custom_field_values`. Esses snapshots não mudam se um administrador alterar posteriormente os rótulos configurados.

O mesmo rótulo pode ser usado em mais de um ramo do mesmo campo (por exemplo, **Outro** em cada componente), desde que ligado a opções superiores diferentes. Dentro do mesmo ramo (mesma opção superior) o rótulo continua único. Ao editar uma opção já criada, a lista **Opção do campo superior que libera esta opção** permite mudar o ramo ao qual ela pertence; se a opção estiver em uso em chamados e for desligada, o sistema avisa.

### Importar o modelo de campos recomendado

No topo da tela, o expander **Importar modelo de campos recomendado (Tipo de suporte › Sistema › Componente › Evento)** cria de uma vez a hierarquia do documento *Recomendações para campos de chamados*:

- **Tipo de suporte** (raiz): TI, Comercial, Financeiro e Administrativo.
- **Sistema ou serviço** (nível 2): os sistemas de cada área, como Monitoração Synapse, Segurança (SCA), Servidores e virtualização, Armazenamento e discos, Redes, E-mail e colaboração, Acessos e usuários, Estações de trabalho, Serviços Linux, Clientes, Propostas, CRM, Contas a receber/faturas e NFS-e, Contas a pagar e despesas, Contratos e SLA e Documentação e treinamento.
- **Componente** (nível 3): o que é afetado, por exemplo Agente Synapse, Coletas SNMP, Varredura CIS Nível 1, Proxmox/Hyper-V/Nutanix ou Docker/Podman/Kubernetes. Nas áreas Comercial, Financeiro e Administrativo o componente é **Geral**.
- **Evento ou sintoma** (nível 4): a manifestação do problema, sempre terminando com **Outro**.
- Opcionalmente, sete campos independentes (sem dependência): Tipo de ocorrência, Origem do chamado, Impacto, Urgência, Ambiente, Reincidente (30 dias) e Aguardando terceiro.

A importação exige a confirmação do administrador e registra `IMPORT_TICKET_CUSTOM_FIELDS_PRESET` na auditoria, com a quantidade criada e reaproveitada. Depois disso, tudo se comporta como se tivesse sido criado manualmente: renomear, reordenar, marcar como obrigatório, trocar a opção superior, desativar, acrescentar opções ou remover campos (na ordem inversa) nas telas abaixo. A importação é idempotente: campos e opções que já existem com o mesmo nome e o mesmo pai são reaproveitados, nunca duplicados, então clicar novamente só completa o que faltar. O resultado é mostrado logo acima do expander.

## Classificação do chamado (campos encadeados)

No chamado aberto (lista de chamados), logo abaixo da descrição, aparece o bloco **Classificação do chamado · <caminho atual>**. Ele existe somente quando o administrador criou ao menos um campo ativo. A dinâmica segue as telas de categorização de chamados do Desk Manager:

- O primeiro nível mostra o nome do campo raiz (por exemplo, **Tipo de chamado**). Campos raiz que não têm nenhum campo dependente ficam agrupados no subpainel **Campos complementares sem dependência (x/y preenchidos)**, para que a hierarquia principal fique no topo.
- Quando uma opção é escolhida, o nível seguinte aparece automaticamente, indentado, com a seta ↳ e o nome do campo derivado, apenas com as opções ligadas àquela escolha. Isso vale para qualquer profundidade (até quatro níveis de indentação).
- Cada ramo raiz evolui de forma independente: escolher TI não bloqueia um campo raiz que depende de outra escolha.
- Se o próximo campo derivado ainda não aparece, o sistema informa quais opções superiores liberam esse campo e como corrigir em Configurações.
- Trocar uma escolha limpa imediatamente todos os níveis abaixo dela (no formulário e no próximo salvamento), evitando combinações inválidas.
- O caminho atual é exibido como **A › B › C** e, quando há chamados anteriores com a mesma classificação final resolvidos ou fechados nos últimos 15 dias, aparece um aviso com a quantidade, para consultar soluções anteriores.
- **Salvar classificação** grava os snapshots, registra o evento **Classificação** na linha do tempo/histórico e na auditoria (`CLASSIFY_TICKET`). **Limpar classificação** remove os valores gravados.
- O servidor revalida a hierarquia antes de gravar: uma opção que não pertence à escolha do campo superior é recusada. Chamados resolvidos/fechados são somente leitura; reabra antes de reclassificar. A edição exige permissão de edição no módulo Chamados e acesso ao cliente do chamado.

## Variáveis dos modelos de resposta

Os modelos aceitam somente estes tokens entre colchetes. Tokens desconhecidos são recusados na criação do modelo. A substituição acontece no momento do envio (e na pré-visualização), usando os dados do chamado aberto.

| Variável | O que é substituído | Exemplo |
| --- | --- | --- |
| `[chamado]` | Número (ID) do chamado | `#1` em `número: #[chamado]` |
| `[assunto]` | Assunto do chamado (o assunto do e-mail que o abriu, quando criado por e-mail) | `Erro SNMP no roteador` |
| `[solicitante]` | Nome do solicitante | `Maria Souza` |
| `[email_solicitante]` | E-mail do solicitante | `maria@cliente.com` |
| `[cliente]` | Cliente do chamado (razão social ou, na falta dela, o nome do cliente; fica vazio quando o chamado não tem cliente) | `Cliente Teste` |
| `[maquina]` | Máquina associada ao chamado | `Desk01` |
| `[status]` | Status atual do chamado | `Em andamento` |
| `[prioridade]` | Prioridade atual | `Normal` |
| `[categoria]` | Classificação registrada nos campos encadeados | `Incidente › Rede › Firewall` |
| `[resolucao]` | Descrição/resolução do chamado | `O monitoramento parou de receber dados...` |

O texto é substituído literalmente; não é executado como código nem como template arbitrário. A mensagem enviada mantém o assunto `[Chamado #<id>] <assunto original>`, para que a resposta do cliente volte ao mesmo chamado.

## Modelos padrão

Em **Configurações → Modelos de resposta ao solicitante**, o botão **Criar modelos padrão** cria (sem sobrescrever modelos existentes de mesmo nome) quatro modelos já ligados à sugestão pelo status:

| Modelo | Sugerido quando o status for | Texto |
| --- | --- | --- |
| Chamado Cancelado | Cancelado | Olá [cliente], tudo bem? Seu chamado com o Assunto: [assunto] e número: #[chamado] foi cancelado pois foi aberto erroneamente ou por duplicidade a outra ocorrência. Qualquer dúvida estamos à disposição. Até logo! |
| Finalizado com Sucesso | Resolvido | Olá [cliente], tudo bem? Seu chamado com o Assunto: [assunto] e número: #[chamado] foi finalizado com sucesso. Para qualquer dúvida, entre em contato com nossa equipe. Obrigado! |
| Chamado Pendente | Em andamento | Olá [cliente], tudo bem? Seu chamado com o Assunto: [assunto] e número: #[chamado] está pendente com nossa equipe. Assim que possível entraremos em contato. Até logo. |
| Chamado Transferido | Em triagem | Olá [cliente], tudo bem? Seu chamado com o Assunto: [assunto] e número: #[chamado] foi transferido para o responsável. Qualquer dúvida estamos à disposição. Até logo! |

Cada modelo pode receber outros padrões de sugestão (forma de atendimento e causa) na seção **Padrões de sugestão manual** ou pelo seletor **Sugerir quando o status for** dentro do modelo.

## Envio e segurança

No chamado, escolher/carregar o modelo apenas preenche o editor. Quando existe um modelo com regra compatível com o status atual, ele já vem pré-selecionado com o marcador **Sugestão ·**; o atendente pode editar e revisar o texto e a pré-visualização. A mensagem só é enviada ao solicitante ao pressionar **Enviar resposta ao solicitante**, com o bloqueio de edição do chamado adquirido. Respostas enviadas são adicionadas ao histórico e à auditoria.

## Envio da resposta e limpeza do editor

Ao enviar, o sistema grava primeiro a **Tentativa de resposta por e-mail** no histórico (assunto e texto), envia pela conta SMTP escolhida e só então troca o evento para **Resposta por e-mail enviada** (ou **Falha no envio da resposta por e-mail**). O editor é limpo na atualização seguinte, antes de ser montado, para não gerar erro de widget; a confirmação continua visível acima do editor.

## Manual passo a passo (com telas)

Para criar os campos manualmente, sem usar a importação do modelo, siga o **Manual passo a passo: criação dos campos dos chamados** (`docs/manual/manual-criacao-campos-chamados.pdf`). Ele mostra, com 54 telas reais, como um administrador cria o campo raiz *Tipo de suporte*, depois os campos subordinados *Sistema ou serviço*, *Componente* e *Evento ou sintoma*, e em seguida as **Opções dos campos**, ligando cada opção à opção superior correta. Inclui também o campo independente *Impacto*, a edição de campo, a troca da opção superior de uma opção existente, a remoção de campos na ordem inversa e a classificação funcionando dentro do chamado. O **Apêndice A** traz a hierarquia completa do modelo recomendado.
