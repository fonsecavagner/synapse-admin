# Auditoria de CRM, financeiro e relatórios

**Escopo:** revisão estática de `crm.py`, `finance_integrations.py`, `proposals.py`, `monitoring_reports.py`, áreas correspondentes de `app.py`, `client_scope.py` e schema embutido em `app.py`. Não houve acesso ao banco, execução de alteração ou escrita no código da aplicação. As linhas abaixo referem-se ao checkout examinado.

## Síntese

O produto tem um CRM leve de oportunidades/atividades, propostas comerciais versionadas e um financeiro operacional com faturas/rabiscos de NFS-e, lançamentos, importação OFX, conciliação e relatórios. A interface deixa explícito que não emite NFS-e nem efetua cobrança bancária; recomenda-se preservar esse limite, sem tratar o módulo como contabilidade ou ERP fiscal.

Existem controles úteis: valores monetários armazenados em centavos no CRM e financeiro; verificação de permissões recentes nas gravações; escopo por cliente em consultas relevantes; PDF de proposta com revisão; tokens de aceite com hash, expiração e uso único; OFX limitado a 10 MB com deduplicação; relatórios de monitoramento filtrados a partir das máquinas acessíveis. Os riscos de maior impacto são leituras que não revalidam escopo de cliente em determinadas rotas do CRM/propostas e um relatório financeiro que soma faturas não canceladas como obrigação prevista, sem distinguir liquidadas de pendentes. Não há achado que, só pelo código examinado, justifique P0.

## Achados

### F1 — Atividades de CRM são consultadas pelo ID da oportunidade sem filtro de escopo no ponto da leitura

**Prioridade: P1 | Existente:** filtro de cliente na listagem e checagem antes de gravar atividades. **Lacuna:** a consulta às atividades não revalida escopo nem atividade/tenant via JOIN.

Em `crm.py:498–509`, a tela busca atividades apenas por `a.opportunity_id` e as renderiza. A oportunidade normalmente veio da lista filtrada, mas o próprio render não reafirma a autorização no momento da leitura. Se os limites de escopo mudarem durante a sessão ou houver inconsistência entre lista e objeto carregado, detalhes de atividade podem ser exibidos fora do escopo atualizado. As notas podem conter dados pessoais e contexto comercial.

**Correção:** adicionar JOIN com `crm_opportunities` e predicado parametrizado por `client_id`; para usuário com escopo restrito, não expor registros com `client_id IS NULL` salvo política explícita para leads sem cliente. Revalidar a oportunidade antes de consultar a timeline e cobrir alteração concorrente de escopo com teste.

### F2 — Dados de propostas têm reconsulta por ID sem novo filtro de cliente

**Prioridade: P1 | Existente:** lista inicial e templates filtrados pelo escopo do cliente em `proposals.py:668–728`; funções de escrita também validam permissão do módulo. **Lacuna:** reconsulta de detalhes/histórico/aceite sem filtro de cliente e sem checagem atual de escopo.

Em `proposals.py:746–749`, após escolher um ID apresentado na lista, o código busca proposta, revisões e dados de aceite pelo ID, sem `client_id` autorizado. As opções de seleção vêm da consulta filtrada, reduzindo exposição no fluxo normal, mas a leitura de detalhe não mantém a mesma condição de autorização. Revogação de acesso durante sessão ou divergência de estado pode expor conteúdo integral do documento e dados de signatário/destinatário. `proposals.py:319–328` verifica permissão de edição ao revisar, mas não checa que o cliente da proposta continua no escopo do usuário; `send_proposal_email` (`372–396`) também checa nível do módulo e destinatário cadastrado, não escopo de cliente. A criação verifica clientes? `create_proposal` deve ser mantida como ponto de validação; aplicar o mesmo controle uniforme a todas as ações.

**Correção:** revalidar `client_id` autorizado em cada leitura e escrita de proposta, revisão, envio e listagem de aceite; impedir reuso de objeto selecionado fora da consulta permitida. Criar testes para usuário restrito com permissão CRM/Propostas, revogação durante sessão, cliente fora de escopo e cliente removido.

### F3 — Relatório financeiro soma faturas não canceladas como total do período, sem excluir pagas nem explicar o significado

**Prioridade: P1 | Existente:** filtros de data e cliente, status `Cancelada` excluído, resumo separado de lançamentos conciliados e limite de 5.000 linhas no detalhamento. **Lacuna:** relatório não separa em aberto, parcialmente recebida e paga; a soma por vencimento não é apresentada como previsão ou saldo a receber.

Em `app.py:4308–4313`, `invoice_totals` soma `amount_cents` de toda fatura/NFS-e com vencimento no período e status diferente de cancelada. As linhas usam a mesma seleção; o relatório mostra `status` no detalhe, mas o resumo em `4327` pode induzir leitura como valor a receber, ainda que a fatura esteja paga. Entradas/saídas são uma métrica de caixa distinta, sem dupla contagem de lançamentos conciliados (`4296–4307`). A mistura de caixa e vencimentos no mesmo PDF exige rotulagem clara.

**Correção:** separar relatório de caixa realizado de posição de contas a receber; para posição em aberto, apurar saldo líquido de conciliações/recebimentos e classificar status. Se o produto não controla pagamentos parciais de faturas, chamar a métrica de “valor nominal de faturas com vencimento no período” e declarar que não representa inadimplência/saldo aberto. Manter totalização sem truncamento e informar separadamente a limitação de linhas (já indicada em `4338–4341`).

### F4 — Semântica e precisão de oportunidades: probabilidade pode divergir da etapa e ponderação trunca centavos por oportunidade

**Prioridade: P2 | Existente:** probabilidade editável e ponderação identificada como estimativa comercial, não lançamento financeiro (`crm.py:279`). **Lacuna:** defaults de etapa não são regra, nem há base de calibração explícita.

`crm.py:20–27` define probabilidades padrão por etapa, mas o usuário pode informar qualquer percentual válido (`72–112`, UI `350–352`, `422–425`), inclusive 0% em “Ganho” ou 100% em “Perdido”. A previsão ponderada soma `valor_cents * probability // 100` por registro (`crm.py:269–283`), descartando fração de centavo individualmente. Essa perda é pequena, porém a liberdade de probabilidade por etapa pode reduzir comparabilidade e valor preditivo do pipeline.

**Correção:** documentar a política da estimativa, permitir probabilidade personalizada com trilha e sinalização, ou sincronizar com a etapa e oferecer override explícito. Arredondar com regra decimal/centésimo definida, idealmente acumular valores com `Decimal` ou inteiro escalado e arredondar uma vez. Exibir valor bruto e ponderado com moeda BRL.

### F5 — Captura de contatos e notas sem controles de minimização/retensão no CRM

**Prioridade: P2 | Existente:** validação de formato/limites para e-mail, telefone, notas e detalhes (`crm.py:28–50`, `72–103`, `154–196`); log registra metadados e contagem de caracteres para atividades (`crm.py:537–538`). **Lacuna:** não há indicação de classificação, política de retenção/expurgo ou aviso de não inserir dados sensíveis.

O CRM armazena nome, e-mail, telefone, notas e detalhes de atividade; a pesquisa inclui e-mail (`crm.py:303–305`) e texto aparece na interface (`503–507`). Limites de tamanho não impedem que sejam incluídos dados sensíveis ou excessivos. O módulo não oferece exportação/importação, consentimento/canal ou ferramenta específica de correção/exclusão de dado pessoal observada nesta revisão.

**Correção:** orientar usuários a guardar apenas dados comerciais necessários; publicar política de retenção compatível com o processo; avaliar solicitação de acesso/correção/eliminação e pseudonimização conforme regras aplicáveis; restringir acesso por necessidade de conhecer, registrar consultas/exportações sensíveis e definir fluxo para arquivamento/exclusão auditável. Não enviar conteúdo de notas por alertas.

### F6 — Importação OFX pode falhar em arquivos grandes em quantidade de transações e restringe deduplicação ao fingerprint/escopo atual

**Prioridade: P2 | Existente:** arquivo até 10 MB (`finance_integrations.py:13–20`), exige FITID (`47–61`), sanitiza controles de texto, e a importação ignora duplicatas (`app.py:4063–4093`). **Lacuna:** o limite em bytes não limita a quantidade de transações, número de linhas renderizadas ou duração da transação.

O parser usa regex sobre todo o arquivo e materializa a lista completa (`finance_integrations.py:47–82`); a UI cria tabela completa, executa consultas por registro e faz inserts em loop (`app.py:4064–4093`). Arquivo de 10 MB com muitas entradas pode ocupar memória e congelar a sessão. A pré-checagem de duplicatas filtra pela conta e pelo escopo de cliente, enquanto a checagem de cada FITID antes do insert não inclui fingerprint no SQL (`4085`); a restrição única do banco pode evitar conflito, mas esta revisão não confirmou o schema/index específico. O resultado precisa ser tratado como limitação/candidato a verificação, não como defeito provado de unicidade.

**Correção:** impor limite de transações e de duração; deduplicar em lote com chave explícita `(account_fingerprint, external_fitid)`, índice único e transação atômica; paginar/pré-visualizar amostra quando necessário; indicar número de linhas rejeitadas/inválidas e permitir exportar erros sem expor número de conta. Usar fingerprint de conta com entropia suficiente ou HMAC com segredo, pois hash simples de identificador de baixa entropia é reversível por tentativa.

### F7 — Falta trilha uniforme/atômica em mutações financeiras

**Prioridade: P2 | Existente:** várias ações financeiras são rechecadas ao gravar e geram auditoria; exclusão é bloqueada para registros conciliados; mensalidade é ocultável na interface. **Lacuna:** algumas alterações gravam e só depois registram auditoria, em transações distintas.

Por exemplo, atualização de contrato grava em `app.py:3930–3935` e chama `audit_event` depois de sair da conexão; as mutações de métodos de pagamento seguem padrão semelhante (`4215–4249`, `4263–4269`). Uma falha entre gravação e log pode deixar alteração sem auditoria. O valor de mensalidade é controlado por checkbox (`3881–3883`), não por permissão separada: usuários com acesso de visualização ao Financeiro recebem o dado se escolherem “Mostrar valores”, dependendo também do conjunto `clients` já filtrado pelo escopo.

**Correção:** colocar gravação e auditoria na mesma transação quando suportado; validar linha afetada e estado fresco; decidir se valores de contrato exigem capacidade/permissão distinta de acesso financeiro geral. Preservar máscara por padrão e explicar a permissão específica.

### F8 — Proposta registra e-mail do signatário, mas não vincula verificação ao destinatário autorizado

**Prioridade: P2 | Existente:** token aleatório forte, apenas hash armazenado, validade, uso único, invalidação em revisão e texto que não promete assinatura qualificada (`proposals.py:367–423`, `426–453`, `472–500`). **Lacuna:** aceite público aceita e-mail informado pelo usuário sem comparar com o destinatário do token.

`validate_acceptance` exige e valida o e-mail (`proposals.py:461–469`), mas `record_proposal_acceptance` não exige que `signer_email` seja igual ao destinatário do link (`472–499`). Quem obtiver/receber o link pode declarar outro signatário; isso não comprova identidade ou autoridade para aceitar. Também são armazenados nome, cargo, e-mail e dados do destinatário, portanto link individual deve ser tratado como credencial bearer.

**Correção:** exigir confirmação por código/OTP enviado ao destinatário registrado ou explicar que o e-mail é autodeclarado e registrar evidência de entrega/consentimento; exibir aviso de confidencialidade antes de abrir PDF; evitar token em logs/referrer e aplicar limitação de tentativas. Não chamar o fluxo de assinatura digital/qualificada.

### F9 — Navegação oferece visibilidade por módulo, mas concentra Propostas sob grupo “CRM”

**Prioridade: P3 | Existente:** `allowed_pages` é montado de acordo com nível, grupos são montados separadamente e `page == ...` revalida Financeiro/CRM/Propostas (`app.py:3435–3544`, `3605–3654`). **Lacuna:** associação conceitual CRM–Propostas pode confundir usuários; navegação não substitui autorização de registros.

Propostas aparece como submenu CRM (`app.py:3477–3479`, `3529–3538`), embora possua permissão própria. O módulo é funcionalmente relacionado a vendas, mas usuários com acesso apenas a propostas podem não prever onde encontrá-lo. A página de Financeiro tem sete abas com tarefas operacionais distintas (`3658`), sem separação de capacidade para consulta de valores contratuais.

**Correção:** renomear o grupo para “Comercial” ou manter Propostas com rótulo visível próprio; usar a mesma taxonomia na gestão de permissões. Manter verificação de autorização no handler e nas consultas de cada registro, independente do menu.

### F10 — Relatórios de monitoramento expõem inventário e detalhes operacionais em PDF

**Prioridade: P2 | Existente:** a consulta base filtra por cliente autorizado quando `allowed_client_ids` existe (`monitoring_reports.py:71–104`), e a UI usa a lista filtrada de clientes (`626–672`). **Lacuna:** PDF pode incluir serial, IP, processos, logs resumidos, serviços, hardware e histórico sem confirmação específica de sensibilidade; não há controle de validade/expiração para o PDF em session state.

O relatório inclui serial de hardware (`monitoring_reports.py:515–539`), IP e processos (`373–405`, `489–513`), entre outros. `render_monitoring_reports_ui` salva bytes PDF em `st.session_state` até descarte da sessão (`702–743`). Isso é apropriado para operação técnica, mas aumenta risco de compartilhamento indevido e exposição em dispositivo compartilhado.

**Correção:** permitir perfis/seções predefinidas com padrão mínimo; confirmar escopo e dados sensíveis antes da geração; aplicar controle de acesso também ao relatório pronto após mudança de permissão; evitar persistência longa no estado de sessão e registrar download/auditoria com filtros e usuário. Não incluir serial/IP por padrão em relatório executivo enviado ao cliente.

## Comparação de referência: recursos que cabem no produto

O comparativo usa quatro fontes oficiais; os produtos têm posicionamentos distintos e não são equivalentes diretos. O contexto adequado é usar controles e convenções como referência, não copiar todo o escopo de um ERP.

| Produto | Funções documentadas relevantes | Aplicação ao Synapse |
|---|---|---|
| HubSpot CRM | Permissões por objeto para ver/criar/editar/excluir, por registros do usuário/equipe/todos; controles de comunicação, importação/exportação, associações e exportação aprovada. [Guia oficial de permissões](https://knowledge.hubspot.com/user-management/hubspot-user-permissions-guide) | Boa referência para separação de capacidades (ler, editar, exportar, comunicar) e nível de registro. Não requer reproduzir marketing automation. |
| Zoho CRM | Documentação oficial organiza perfis, papéis, hierarquia, compartilhamento, conformidade e audit log. [Security Control](https://help.zoho.com/portal/en/kb/crm/security-control) e [documentação geral](https://www.zoho.com/crm/help/) | Referência para permissões e governança/auditoria no CRM leve; recomenda adicionar delegação/visibilidade configurável além de um único nível por módulo. |
| Odoo | Documentação distingue Invoicing standalone de Accounting; o segundo cobre escrituração de partidas dobradas, conciliação, relatórios, orçamento e ativos. [Accounting and Invoicing](https://www.odoo.com/documentation/20.0/applications/finance/accounting.html) e [CRM](https://www.odoo.com/documentation/20.0/applications/sales/crm.html) | Comparação útil para estabelecer fronteira: o Synapse pode controlar lançamentos, documentos gerenciais e conciliação simples sem se declarar contábil/fiscal. Se optar por contabilidade, precisaria de outra classe de produto e escopo de compliance. |
| Omie | Relatório oficial “Contas a Receber em Aberto” toma data prevista, período e data-base, apresenta valores pendentes e permite personalização/exportação. [Ajuda Omie](https://ajuda.omie.com.br/pt-BR/articles/6846339-relatorios-financas-contas-a-receber-em-aberto) | Bom benchmark brasileiro para deixar inequívoco o conceito de saldo aberto, previsão e período. Sugere separar visão de contas a receber do relatório de caixa; não implica necessidade de emissão fiscal integrada. |

## Recomendações prioritárias

1. **Antes de liberar para mais perfis:** fechar autorização por cliente no CRM/propostas em todas as leituras e mutações; testar revogação, escopo vazio, cliente sem vínculo e usuário sem permissão. Reconfirmar `allowed_client_ids` fresco no ponto de uso.
2. **Precisão financeira:** separar caixa realizado, faturas por vencimento e saldo aberto; explicar o que status e conciliação significam. Manter aviso de que rascunho NFS-e não equivale a emissão fiscal e cobrança não é enviada/confirmada.
3. **Privacidade:** restringir/mascarar mensalidade com capacidade explícita; proteger PDF e links de aceite; definir minimização e retenção para contatos, notas, e-mail de signatário e relatórios de infraestrutura.
4. **Desempenho:** limite também em quantidade de transações OFX; inserção/deduplicação em lote; paginação no histórico de atividades e relatórios extensos. O CRM e propostas limitam listas em 500, e relatórios financeiros limitam detalhe em 5.000, mas precisam oferecer refinamento/continuação em vez de apenas limite fixo.
5. **Competitividade com escopo sustentável:** acrescentar atividades com conclusão/lembretes e associações claras; histórico auditável de etapa/probabilidade; filtros por responsável, etapa e data; exportação controlada e relatórios de pipeline. Para financeiro, melhorar vencimentos/saldo e conciliação parcial apenas se demanda de negócio justificar; não anunciar contabilidade, DRE fiscal, folha, apuração tributária ou emissão oficial sem produto e validações próprios.
6. **Usabilidade:** nomear o agrupamento comercial de forma intuitiva; padronizar datas monetárias e rótulos do relatório; destacar recortes/linhas omitidas, período selecionado, escopo cliente e natureza gerencial dos totais.

## Fontes oficiais verificadas

As páginas foram abertas e lidas em 20/12/2026; URLs abaixo são primárias dos fornecedores.

- HubSpot, *HubSpot user permissions guide*, atualizado em 11/12/2026: https://knowledge.hubspot.com/user-management/hubspot-user-permissions-guide
- Zoho, *CRM Security Control* (perfis, papéis, territórios, compartilhamento, conformidade e auditoria): https://help.zoho.com/portal/en/kb/crm/security-control
- Zoho, *Zoho CRM Help*: https://www.zoho.com/crm/help/
- Odoo, *Accounting and Invoicing*, documentação 20.0: https://www.odoo.com/documentation/20.0/applications/finance/accounting.html
- Odoo, *CRM*, documentação 20.0: https://www.odoo.com/documentation/20.0/applications/sales/crm.html
- Omie, *Relatórios: Finanças — Contas a Receber em Aberto*, 08/10/2026: https://ajuda.omie.com.br/pt-BR/articles/6846339-relatorios-financas-contas-a-receber-em-aberto
