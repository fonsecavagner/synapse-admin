<!-- Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project. SPDX-License-Identifier: AGPL-3.0-only; see LICENSE. -->
# Regras de classificação automática de chamados por e-mail

Este documento explica como o Synapse Admin associa cada mensagem recebida na caixa de **Recebimento de chamados por e-mail** a um cliente, o que pode ser preenchido em cada campo do cadastro de regras e como evitar regras que não funcionam.

> Se você gostou do projeto, me pague uma pizza. **Pix: pix@vagnerfonseca.com.br** *Sua contribuição é bem vinda.*

## 1. Onde fica

O painel fica em **Configurações → Chamados por Email → Regras de classificação automática por cliente**, antes da política de retenção de chamados. Só administradores veem e editam as regras. As regras ficam armazenadas cifradas nas configurações de integração (`ticket_email_classification_rules`) e toda criação, alteração e remoção é registrada na auditoria (`CREATE/UPDATE/DELETE_TICKET_EMAIL_CLASSIFICATION_RULE`).

## 2. Quando as regras são aplicadas

O worker de e-mail varre a caixa a cada 2, 5, 10, 15 ou 20 minutos (intervalo configurado) e processa cada mensagem nova na seguinte ordem:

1. **Resposta de chamado existente primeiro.** Se o assunto contém o ID do chamado (`[Chamado #12]`, `Chamado #12` ou `Atualização do chamado #12:`), se há headers `In-Reply-To`/`References` apontando para uma mensagem já importada, ou se o remetente já tem um único chamado aberto com o mesmo assunto sem prefixos, a mensagem entra como comentário naquele chamado. **As regras não são aplicadas nesse caso**: o chamado já tem cliente.
2. **Mensagem sem vínculo de thread** (ou cujo chamado de origem está resolvido/fechado): é avaliada como possível **novo chamado**. As regras ativas são aplicadas.
3. **Conflito de thread.** Se a mensagem tem ID de chamado e também headers apontando para outro chamado (ou vários chamados ancestrais), ela é marcada como **Ambígua** e fica para triagem manual, mesmo que uma regra corresponda.

Portanto, uma regra só classifica mensagens que podem abrir um novo chamado.

## 3. Campos do formulário "Adicionar regra de classificação"

| Campo na tela | O que é | Obrigatório | Limites e formato |
|---|---|---|---|
| **Quantidade de itens para comparação** | Quantos critérios a regra terá | Sim | 1 a 10 |
| **Combinar os itens de comparação** | Aparece quando a quantidade é maior que 1. **Todos os itens (E)** ou **Qualquer item (OU)** | Sim (padrão E) | `E` = todos os critérios precisam corresponder; `OU` = basta um critério corresponder |
| **Nome da regra** | Identificação para o administrador; aparece no título da regra salva | Sim | Até 100 caracteres (ex.: "Suporte – Cliente ACME") |
| **Item de comparação N → Critério** | Que parte da mensagem será comparada e de que forma | Sim | Uma das 10 opções da seção 4 |
| **Item de comparação N → Valor a comparar** | O texto, endereço, domínio ou expressão usada na comparação | Sim | Até 1.000 caracteres; não pode ficar vazio |
| **Classificar para o cliente** | Cliente que recebe os chamados que corresponderem à regra | Sim | Lista dos clientes visíveis para o administrador |
| **Regra ativa** | Se a regra é considerada. Desmarcada, a regra fica salva mas é ignorada | — | Marcado por padrão |

Botões:

- **Adicionar regra**: valida e salva. Depois de salvar, todos os campos voltam ao padrão (1 item, E, cliente inicial, ativo) e uma mensagem confirma o salvamento.
- **Cancelar e limpar campos**: descarta o que foi digitado sem salvar e limpa o formulário.
- **Quantidade de itens**: aumente o número para abrir mais linhas "Item de comparação"; reduza para fechar as últimas. Ao diminuir, os valores das linhas removidas não são salvos.

Regras salvas aparecem como blocos recolhidos com o título `Nome · N critério(s), todos obrigatórios (E) ou qualquer critério (OU) · Ativa/Inativa`. Dentro do bloco o administrador pode:

- **Salvar alterações**: regrava nome, critérios, combinação, cliente e estado.
- **Cancelar edição**: volta os campos aos valores salvos, sem gravar.
- **Remover regra salva**: exige marcar **Confirmo remover esta regra** antes.

Se o cliente de uma regra antiga foi apagado, a regra mostra um aviso e só permite removê-la.

## 4. O que pode ser preenchido em cada critério

As comparações **não diferenciam maiúsculas de minúsculas** (tudo é comparado em minúsculas), mas **diferenciam acentos**: `impressão` não corresponde a `impressao`. Escreva o valor com a mesma grafia usada pelos e-mails.

| Critério (rótulo na tela) | Compara com | Formato do valor | Exemplo de valor | Corresponde a |
|---|---|---|---|---|
| **E-mail do remetente — exato** | Endereço completo do remetente | Um endereço completo `nome@dominio`, **sem** nome de exibição | `fiscal@acme.com.br` | `fiscal@acme.com.br`, `Fiscal <Fiscal@ACME.com.br>` |
| **E-mail do remetente — regex restrita** | Endereço completo, buscando o padrão em qualquer trecho | Regex restrita (seção 5) | `^nf-.*@acme\.com\.br$` | `nf-eletronica@acme.com.br` |
| **Domínio do remetente — domínio/subdomínios** | Domínio do remetente | Domínio com pelo menos dois rótulos; aceita um `@` inicial | `acme.com.br` | `acme.com.br` e `filial.acme.com.br` |
| **Domínio do remetente — regex restrita** | Domínio do remetente, buscando o padrão em qualquer trecho | Regex restrita | `acme\.com` | `acme.com.br`, `acme.com`, `acme.com.py` |
| **Assunto — exato** | Assunto inteiro | Texto sem prefixos | `impressora parada` | `Impressora parada`, `RE: FWD: Impressora parada`, `[ACME] Impressora parada` |
| **Assunto — contém parte** | Assunto que contém o trecho | Texto curto e específico | `nfe` | `Erro na NFe de saída` |
| **Assunto — regex restrita** | Primeiros 200 caracteres do assunto **original** (com prefixos) | Regex restrita | `fatura\s2026/12` | `Fatura 2026/12 em aberto` |
| **Corpo — exato** | Corpo inteiro da mensagem (texto sem HTML) | O texto completo, muito específico | `pedido de acesso vpn` | Mensagem cujo corpo é exatamente essa frase |
| **Corpo — contém parte** | Corpo que contém o trecho | Texto curto e específico | `toner da copiadora` | "solicitamos a troca do toner da copiadora do 2o andar" |
| **Corpo — regex restrita** | Primeiros 8.000 caracteres do corpo original | Regex restrita | `contrato.*vencido` | "informamos que o contrato está vencido" |

Detalhes importantes de cada critério:

- **Remetente**: usa o endereço do cabeçalho `From`. Quando o `From` vem de formulário/robô e não corresponde a um e-mail válido, o sistema usa o `Reply-To` nos critérios de e-mail, como no fallback por domínio.
- **E-mail — exato**: o valor precisa ser um endereço completo. `Fiscal ACME <fiscal@acme.com.br>` é recusado com "Informe um endereço de e-mail completo válido." — escreva só `fiscal@acme.com.br`. A parte antes do `@` tem no máximo 64 caracteres e o domínio precisa ser válido.
- **Domínio**: o valor é normalizado (minúsculas, sem ponto final, domínios internacionais em punycode). Um `@` no início (`@acme.com.br`) é aceito e ignorado. Espaços, `/`, `:`, `@` no meio ou um único rótulo (`localhost`, `acme`) são recusados com "Domínio inválido". Subdomínios do valor também correspondem: `acme.com.br` atende `ti@filial.acme.com.br`. Não há correspondência parcial: `acme.com.br` **não** atende `acme.com.br.evil.net`.
- **Assunto — exato**: corresponde ao assunto completo ou ao assunto sem os prefixos que clientes de e-mail e o próprio sistema adicionam: `RE:`, `FW:`, `FWD:`, `ENC:` (repetidos ou combinados), etiquetas entre colchetes com até 40 caracteres (`[EXTERNO]`, `[ACME-SISTEMA]`) e `Atualização do chamado #N:`. Espaços múltiplos são tratados como um. O valor não precisa ter prefixos.
- **Assunto — contém parte**: procura o trecho no assunto completo **ou** no assunto sem prefixos. Um trecho como `re: falha` pode nunca corresponder porque a busca não vê a "palavra" RE separada; prefira o trecho do conteúdo (`falha na rede`).
- **Assunto — regex restrita**: a expressão é testada no assunto **original**, limitado aos primeiros 200 caracteres. Para uma frase no fim de assuntos longos, prefira "contém parte".
- **Corpo**: considera o corpo em texto puro (a parte `text/plain`; quando a mensagem só tem HTML, o HTML é convertido em texto) e **apenas os primeiros 8.000 caracteres**. No "contém parte" a comparação é em minúsculas; no "exato" o corpo é aparado e comparado por inteiro.
- **Corpo — exato** só é útil para mensagens padronizadas (notificações de sistemas, formulários com texto fixo). Para texto livre de pessoas, use "contém parte".

## 5. Regex restrita

Para evitar expressões lentas (ataques de negação de serviço via regex) e abusos, as regex seguem um subconjunto simples:

| Regra | Aceito | Recusado |
|---|---|---|
| Tamanho | Até 256 caracteres, sem caracteres de controle | Texto maior |
| Grupos | Nenhum `( )` | `(abc)+`, `(falha|erro)` |
| Alternância | Nenhum `|` | `a|b` — crie itens separados com combinação **OU** |
| Quantificadores | No máximo **um** `*`, `+`, `?` ou `{n}` / `{n,m}` em toda a expressão | `fatura\s+\d{4}/\d{2}` (três quantificadores) |
| Limite do `{n}` | Até 1.000 | `x{2000}` |
| Classes | Permitidas, inclusive `[0-9]`, `[a-z]`, `[^x]` | — |
| Classes de caracteres | `\d`, `\w`, `\s`, `.` e escapes comuns | — |
| Maiúsculas/minúsculas | Sempre ignoradas | — |

Exemplos válidos: `^nf-.*@acme\.com\.br$`, `acme\.com`, `fatura\s2026/12`, `contrato.*vencido`, `suporte[\s\-]sistema`, `atendimento-?urgente`.

Ao precisar de alternativas (`urgente` ou `crítico`), use **dois itens de comparação** com **Qualquer item (OU)** em vez de `(urgente|crítico)`.

## 6. Como a regra é avaliada: E ou OU

- **Todos os itens (E)**: a regra corresponde somente se **cada** critério corresponder. É o padrão.
- **Qualquer item (OU)**: a regra corresponde se **pelo menos um** critério corresponder.
- Podem ser usados vários critérios do mesmo tipo com valores diferentes. Com 1 item, a escolha E/OU é irrelevante e o seletor fica oculto.

Exemplo com a mensagem `Ti <ti@filial.acme.test>` — assunto `Servidor fora` — corpo `Rede parada`:

| Critérios | E | OU |
|---|---|---|
| domínio `acme.test` + assunto contém `servidor` | corresponde | corresponde |
| domínio `acme.test` + assunto contém `impressora` | não corresponde | corresponde (pelo domínio) |
| domínio `outra.test` + assunto contém `impressora` | não corresponde | não corresponde |
| assunto contém `impressora` + assunto contém `câmera` | não corresponde | não corresponde |

## 7. Todas as regras são avaliadas e conflitos ficam ambíguos

Não existe "primeira regra que ganha". **Todas as regras ativas** são avaliadas para cada mensagem:

| Situação | Categorização gravada no chamado | O que acontece |
|---|---|---|
| Nenhuma regra corresponde | segue para o **fallback de domínio** (seção 8) | — |
| Todas as regras correspondentes apontam para **o mesmo cliente** | **Automática por regra** | chamado vinculado ao cliente |
| Regras correspondentes apontam para **clientes diferentes** | **Ambígua** | chamado **sem cliente**, fica para triagem manual, com a nota "Regras correspondentes apontam para clientes diferentes; classifique manualmente." |
| ID do chamado no assunto + headers de thread divergentes | **Ambígua** | fica para triagem manual |

Para evitar ambiguidade, torne as regras específicas: prefira o e-mail completo ou o domínio do cliente quando um mesmo assunto ("erro de impressora", "falha na VPN") pode vir de vários clientes. Uma regra genérica como "assunto contém `urgente`" para o Cliente A conflita com qualquer regra de outro cliente que também corresponda.

## 8. Fallback por domínios cadastrados no cliente

Quando **nenhuma regra corresponde**, o sistema usa os **Domínios do cliente para triagem automática de chamados** cadastrados na ficha do cliente (**Clientes → Editar cliente**, na ficha do cliente, campo ao lado do SLA). A nota do campo explica o formato.

- Separe vários domínios por linha, vírgula, ponto e vírgula ou espaço. Ex.: `acme.com.br`, `acme.eng.br`.
- Até **50 domínios por cliente**.
- Um remetente corresponde quando o domínio dele é igual a um domínio cadastrado ou a um subdomínio dele (`acme.com.br` atende `loja.acme.com.br`).
- Usa o `From`; se inválido, o `Reply-To`.
- Um único cliente corresponde → **Automática por domínio**.
- O domínio está cadastrado em mais de um cliente → **Ambígua** (triagem manual).
- Nenhum domínio → **Sem categorização** (triagem manual).

O fallback é aplicado mesmo que existam regras cadastradas para outros clientes; ele só é ignorado quando alguma regra correspondeu (inclusive se o resultado for ambíguo).

## 9. Resultados possíveis na triagem

Na triagem do chamado o campo de categorização mostra:

| Valor | Significado | Ação recomendada |
|---|---|---|
| **Automática por regra** | uma ou mais regras corresponderam e apontaram para um único cliente | conferir e seguir o atendimento |
| **Automática por domínio** | nenhuma regra correspondeu; domínio cadastrado no cliente | conferir se o cliente está certo |
| **Ambígua** | conflito entre regras, clientes com o mesmo domínio ou thread divergente | escolher o cliente manualmente |
| **Sem categorização** | nada correspondeu | escolher o cliente manualmente |
| **Manual** | cliente atribuído por uma pessoa | — |

Ao classificar manualmente, o operador escolhe o cliente e a categorização passa a **Manual**. Se o chamado ficou **Ambígua** ou **Sem categorização**, aparece na fila de triagem (aba "Na fila") para atendimento.

## 10. Exemplos prontos

| Objetivo | Nome da regra | Itens | Combinação | Cliente |
|---|---|---|---|---|
| Notas fiscais da ACME | ACME – Fiscal | E-mail do remetente — regex `^nf-.*@acme\.com\.br$` | — | ACME |
| Qualquer pessoa da ACME com "impressora" no assunto | ACME – Impressoras | Domínio `acme.com.br` + Assunto contém `impressora` | E | ACME |
| Chamados de TI da filial | ACME – TI Filial | E-mail exato `ti@filial.acme.com.br` | — | ACME |
| Portal ou intranet da Beta | Beta – Portal | Assunto contém `portal` + Assunto contém `beta` | E | Beta |
| Urgências vindas do e-mail de monitoração | Beta – Monitoração | E-mail exato `alertas@beta.com.br` + Corpo contém `disco` | E | Beta |
| Pedidos de orçamento pela palavra no corpo ou no assunto | Gamma – Orçamento | Assunto contém `orçamento` + Corpo contém `orçamento` | OU | Gamma |

## 11. Erros comuns e como corrigir

| Sintoma | Causa provável | Correção |
|---|---|---|
| "Informe um valor para cada critério da regra." | Um item ficou vazio (ou com espaços) | Preencha todos os itens ou reduza a quantidade de itens antes de salvar |
| "Informe um endereço de e-mail completo válido." | E-mail exato com nome de exibição, sem `@` ou domínio inválido | Escreva só `usuario@dominio` |
| "Domínio inválido" | Espaço, `/`, `:` ou `@` no meio; domínio com um só rótulo (`acme`, `localhost`) | Use o domínio completo, ex.: `acme.local.br` |
| "Regex não aceita grupos nem alternância" | Uso de `( )` ou `|` | Remova grupos; use itens separados com OU |
| "Regex aceita no máximo um quantificador" | Mais de um `*`, `+`, `?` ou `{n}` | Simplifique: `fatura\s2026/12` em vez de `fatura\s+\d{4}/\d{2}` |
| "A regra deve conter de 1 a 10 critérios" | Quantidade fora do limite | Ajuste a quantidade de itens |
| A regra não classifica nada | **Regra ativa** desmarcada, regra correspondeu a nenhuma mensagem, ou a mensagem é resposta de um chamado existente | Ativar a regra, conferir o valor e lembrar que respostas vão para o chamado original |
| Chamado sempre **Ambígua** | Duas regras de clientes diferentes correspondem, ou o mesmo domínio está em dois clientes | Tornar as regras específicas; manter cada domínio em um cliente só |
| Assunto exato nunca corresponde | O valor digitado tem prefixos, pontuação diferente ou é só um trecho | Digite o assunto sem prefixos e completo, ou use "contém parte" |
| Corpo "exato" nunca corresponde | Uso em mensagens livres | Use "contém parte" |
| Trecho no fim do corpo não é encontrado | O corpo passa de 8.000 caracteres | Use um trecho no início do corpo ou uma regex no assunto |
| Regex no assunto não acha texto no fim | A regex de assunto só olha os 200 primeiros caracteres | Use "Assunto — contém parte" |

## 12. Checklist para validar uma regra

1. Cadastre o domínio do cliente na ficha do cliente (fallback).
2. Crie a regra com o mínimo necessário (prefira e-mail exato ou domínio + um critério de assunto/corpo).
3. Envie um e-mail de teste para a caixa configurada em **Recebimento de chamados por e-mail**.
4. Em **Chamados por Email**, use **Sincronizar agora** (exige confirmação) ou aguarde o próximo ciclo do worker.
5. Abra o chamado novo na fila e confira a categorização. Ela também aparece no histórico: "Chamado recebido por e-mail; categorização: ...".
6. Se não classificar como esperado, veja a tabela da seção 11. Se o cliente certo ficar sem chamado, confira se não existe outra regra de outro cliente correspondendo à mesma mensagem.

## 13. Segurança e privacidade

- Só administradores cadastram, editam e removem regras; operadores apenas veem a categorização do chamado.
- As regras são gravadas cifradas (mesma chave das credenciais de integração) e as ações ficam na auditoria com quantidade de critérios, combinação, cliente e estado.
- O classificador não executa código, não acessa a rede e trabalha apenas com os campos da mensagem, já limitados (assunto 200 caracteres na regex, corpo 8.000 caracteres, regex até 256 caracteres).
- O corpo do e-mail é gravado no chamado como descrição; dados sensíveis nele continuam protegidos pelas regras normais de acesso a chamados.

## 14. Implementação (para desenvolvedores)

- `ticket_email.validate_email_classification_rule`: normaliza e valida uma regra (`id`, `name` ≤ 100, `conditions` de 1 a 10, `match_mode` `all`/`any`, `client_id` ≥ 1, `sort_order`, `enabled`). Regras antigas sem `conditions` ou `match_mode` continuam válidas (critério único, E).
- `ticket_email.classify_client_by_email_rules`: avalia as regras ativas de clientes existentes e aplica o fallback de domínio.
- `ticket_email.persist_incoming_tickets`: chama o classificador para cada mensagem que não pertence a uma thread existente.
- `ticket_worker._load_classification_rules`: carrega e revalida as regras a cada ciclo.
- `app.py` (Configurações → Chamados por Email): formulário de criação/edição/remoção.
- Testes: `tests/test_classification_rules_examples.py` (exemplos deste documento), `tests/test_ticket_email_classification.py`, `tests/test_email_classification_fields.py`, `tests/test_classification_rule_ui.py`.
