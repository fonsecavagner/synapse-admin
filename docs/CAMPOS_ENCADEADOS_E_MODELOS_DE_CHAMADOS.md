# Campos encadeados e modelos de resposta dos chamados

A funcionalidade oferece campos de seleção configuráveis, dependência entre campos/opções e modelos reutilizáveis de resposta ao solicitante. A configuração fica separada da classificação automática de e-mails.

O schema completo é criado automaticamente no primeiro boot do sistema, junto com os demais objetos dos chamados. Esta distribuição não inclui scripts de migração histórica nem atualiza bancos de versões anteriores.

## Configuração administrativa

Em **Configurações → Campos e respostas dos Chamados**, administradores podem criar campos de seleção, indicar um campo superior, definir obrigatoriedade e ordem e cadastrar opções. Para campos subordinados, cada opção aponta para a opção específica do campo superior. A tela de abertura do chamado só mostra opções válidas para a escolha anterior e valida as relações novamente antes de gravar.

Ao salvar, o sistema preserva o nome do campo, rótulo e valor da opção em `ticket_custom_field_values`. Esses snapshots não mudam se um administrador alterar posteriormente os rótulos configurados.

## Modelos de resposta e segurança do envio

Os modelos aceitam somente estes tokens entre colchetes: `[chamado]`, `[assunto]`, `[solicitante]`, `[cliente]`, `[maquina]`, `[status]`, `[prioridade]` e `[resolucao]`. Tokens desconhecidos são recusados. O texto é substituído literalmente; não é executado como código nem como template arbitrário.

No chamado, escolher/carregar o modelo apenas preenche o editor. O atendente pode editar e revisar o texto e a pré-visualização; a mensagem só é enviada ao solicitante ao pressionar **Enviar resposta ao solicitante**. Respostas enviadas são adicionadas ao histórico e à auditoria.
