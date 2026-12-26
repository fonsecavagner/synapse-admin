# Regras de limiar e regras de comportamento

**Synapse Admin 1.6.32 — Guia completo**

Este guia explica as duas camadas de regras da monitoração do Synapse Admin:

1. **Regras de limiar por cliente, host ou rótulo** (padrão < máquina < regra), que ajustam o nível de alerta de itens numéricos.
2. **Regras de comportamento** (severidade, notificações, chamados, SLA e saúde do host), que definem como o sistema trata cada item ou host.

As duas ficam em **Monitoração → Administração → "Alertas e regras"**. São camadas diferentes, e a ordem em que agem importa. Por isso o guia começa pela sequência que um alerta percorre e depois explica cada camada, com exemplos e boas práticas.

---

## 1. Como um alerta é avaliado, passo a passo

Quando o agente ou o coletor SNMP envia uma telemetria, o servidor faz esta sequência para cada item monitorado:

1. **O agente calcula o estado com os limiares da máquina.** O agente compara o valor medido (CPU, RAM, swap, conexões TCP e discos por mountpoint) com os limiares gravados na configuração daquela máquina. Se nada foi ajustado, valem os padrões globais (por exemplo, disco WARN 80% / CRIT 90%). O agente já devolve o item como OK, WARN ou CRIT.
2. **O servidor aplica as regras de limiar.** Elas podem elevar ou baixar a severidade de itens numéricos conforme o cliente, o host ou o rótulo.
3. **O servidor aplica as regras de comportamento.** Elas decidem o que fazer com o item já avaliado: mudar a severidade, enviar ou não notificação, abrir ou não chamado, contar ou não no SLA e contar ou não na saúde do host.
4. **A notificação passa pelas regras de notificação.** É ali que ficam o agrupamento por tempo ou quantidade, a janela de manutenção e os canais (e-mail, Telegram, webhook).
5. **O chamado automático é aberto ou fechado.** O fechamento acontece quando o host ou item volta para OK, desde que a regra de comportamento não tenha proibido o chamado.
6. **O SLA e a saúde do host são recalculados** nos relatórios e painéis, já desconsiderando os itens que as regras de comportamento excluíram.

Em resumo, **o limiar decide o nível de um número** e **a regra de comportamento decide o que fazer com o item**. O agente precisa estar atualizado, porque quem calcula os limiares por máquina é o agente local.

---

## 2. Regras de limiar (padrão < máquina < regra)

### 2.1 Para que servem

Servem para ajustar os limites de **itens com valor numérico**, como CPU, RAM, swap, conexões TCP e uso de discos. O objetivo é ter, por exemplo, um disco crítico em 95% no servidor do cliente A e um disco de alerta em 70% no servidor do cliente B, sem precisar mexer na máquina.

<img src="img/regras/01-limiar.png" width="100%">

### 2.2 As três camadas de precedência

O texto "padrão < máquina < regra" quer dizer que a camada de cima pode ser sobreposta pela de baixo:

| Camada | Onde se configura | Quem aplica | Exemplo |
|---|---|---|---|
| **1. Padrão global** | Valores embutidos no sistema | Agente | Disco WARN 80% / CRIT 90% |
| **2. Limiares da máquina** | Painel da máquina em Agentes, SNMP e chaves → "Habilitar ou desabilitar itens" (CPU, RAM, swap, TCP e discos por mountpoint) | Agente | Disco `/dados` WARN 70% / CRIT 95% |
| **3. Regra de limiar** | Administração → Alertas e regras | Servidor, na chegada da telemetria | Para o cliente "Banco", disco WARN 70% / CRIT 90% |

Se a regra 3 mudar o limite, ela prevalece sobre o valor do agente. Se nenhuma regra casar com o item, fica o valor da máquina, que por sua vez prevalece sobre o padrão.

### 2.3 Campos da regra

| Campo | O que faz |
|---|---|
| **Nome** | Aparece no item como origem do limite (origem do limiar) e facilita a auditoria. |
| **Cliente** | Vazio = vale para todos os clientes. Escolhido = só para aquele cliente. |
| **Prioridade** | De 0 a 10.000. Em caso de empate na especificidade, **a maior vence**. O formulário sugere 200. |
| **Host (curinga)** | Padrão de nome do host com `*` e `?`. Exemplos: `PDV-*` (todos os PDVs), `SRV-BANCO*`. Para hosts SNMP, vale o nome do alvo. |
| **Rótulo** | Tag do host no formato `chave:valor`, por exemplo `site:matriz` ou `tipo:servidor`. |
| **Item (regex)** | Qual item a regra afeta. Padrão `disk\|.*`, que significa discos. Também aceita `cpu`, `ram`, `swap` e `tcp`. A regex é validada ao salvar. |
| **Sentido** | **Acima é pior (max)**: crítico quando o valor é ≥ CRIT e alerta quando é ≥ WARN. É o caso de uso de disco, CPU e RAM. **Abaixo é pior (min)**: crítico quando o valor é ≤ CRIT e alerta quando é ≤ WARN. É o caso de disco livre, bateria ou disponibilidade. |
| **WARN / CRIT** | Os valores de corte em %. O formulário sugere 70 e 95. |
| **Ativa/desativa** | Regras desativadas são ignoradas sem precisar excluir. |

Ao salvar, o sistema valida que a regra tem pelo menos um valor definido (WARN ou CRIT). Também valida que o sentido faz sentido: em "max", CRIT precisa ser maior ou igual ao WARN; em "min", precisa ser menor ou igual.

### 2.4 Como a regra "mais específica" é escolhida

Quando várias regras casam com o mesmo item, o sistema calcula uma pontuação de especificidade:

| Critério atendido | Pontos |
|---|---|
| Regra presa a um cliente | 100 |
| Padrão de host definido | 10 |
| Rótulo definido | 5 |
| Item com regex específica (diferente de "qualquer item") | 2 |
| Prioridade (só como desempate) | 1.000 − prioridade |

A regra com a maior pontuação vence. Na prática, a ordem de força é **cliente > host > rótulo > item > prioridade**. Assim, uma regra "só para o cliente Banco" ganha de uma regra genérica com prioridade 10.000. Se duas regras ficarem empatadas, ganha a de maior prioridade.

### 2.5 O que acontece com o item depois

O servidor recalcula a severidade a partir do valor que veio no detalhe do alerta, por exemplo "disco / 92%". O item fica OK, WARN ou CRIT conforme a nova regra. Se a regra deixar o item **OK** (por exemplo, um disco abaixo do WARN da regra), o problema **desaparece** da lista e é fechado automaticamente na próxima atualização. O item fica marcado com o nome da regra que o afetou.

Itens sem valor numérico (um processo parado, por exemplo) passam intactos pelas regras de limiar.

---

## 3. Regras de comportamento

### 3.1 Para que servem

Servem para dizer como o sistema deve tratar um item ou host em situações que não dependem de um número. Exemplos: "o item Papel da impressora nunca abre chamado", "os itens de backup ficam fora do SLA" ou "o CRIT de um PDV do cliente X é tratado só como WARN".

Cada regra tem três partes: **quem ela afeta (condições)**, **quem fica de fora (exceções)** e **o que muda (ações)**.

<img src="img/regras/02-behav.png" width="100%">

### 3.2 Condições: quem a regra afeta

Todas as condições preenchidas precisam bater ao mesmo tempo, como um filtro com "E". As condições vazias são ignoradas, e uma regra sem nenhuma condição vale para tudo.

| Condição | Exemplo |
|---|---|
| Clientes | Cliente "Banco" (um ou vários) |
| Hosts (agente ou SNMP) | A lista mostra só os hosts dos clientes escolhidos, agentes e SNMP juntos |
| Alvos SNMP | Um alvo específico de um coletor |
| Rótulos do host | `site:filial`, `tipo:pdv` |
| Categoria | Servidor, desktop, impressora, rede etc. |
| Sistema operacional (curinga) | `Windows*`, `Ubuntu*` |
| Nome do host (curinga) | `PDV-*` |
| Item (regex) | `disk`, `plugin\|backup.*`, `sca.*` |
| Tipo de item | cpu, ram, swap, disk, network, tcp, uptime, load, service, process, plugin, sca, cve, smart, snmp, backup, certificate, ping, security, host |
| Estado | OK, WARN, CRIT, UNKNOWN, OFFLINE |

<img src="img/regras/06-hosts.png" width="100%">

### 3.3 Exceções: quem fica de fora

As exceções são **clientes, hosts, alvos SNMP, rótulos, nome do host e item**. Basta uma exceção bater para o item sair da regra, mesmo que todas as condições tenham batido.

O sistema também garante sozinho três regras para "Exceto clientes":

- **Nenhum cliente escolhido** em Clientes: a exceção vale para todos os clientes, menos os listados. Exemplo: todos menos "Interno".
- **Um único cliente escolhido**: a opção fica indisponível, com o aviso "Indisponível com um único cliente selecionado", porque uma regra de um cliente só não precisa excluir clientes.
- **Mais de um cliente escolhido**: a lista mostra somente os clientes escolhidos.

<img src="img/regras/07-08-excecoes.png" width="100%">

### 3.4 Ações: o que muda

Cada ação tem três opções: **Manter** (não mexe no que as regras anteriores ou o padrão definiram), **a opção positiva** e **a opção negativa**.

| Ação | Opções | Efeito exato no sistema |
|---|---|---|
| **Severidade** | Manter · Tratar como OK · Rebaixar para WARN · Elevar para CRIT | Muda o nível do item. Em **Tratar como OK**, o item sai da lista de problemas. |
| **Notificações** | Manter · Notificar · **Não notificar** | Com **Não notificar**, a notificação é descartada antes de ir ao e-mail, Telegram ou webhook. O item continua visível na monitoração. O botão "Enviar teste" ignora as regras, para que o administrador possa testar os canais. |
| **Chamados automáticos** | Manter · Permitir · **Não abrir** | Com **Não abrir**, nenhum chamado automático é aberto para o item, mesmo com a integração ligada. Também impede o fechamento automático desse chamado. |
| **SLA** | Manter · Contar · **Fora do SLA** | O item sai do cálculo de disponibilidade nos relatórios de SLA. Um backup com alerta deixa de derrubar a disponibilidade do servidor. |
| **Saúde do host** | Marcar "Não contar estes itens na saúde do host" | O item deixa de influenciar o semáforo do host. O host pode ficar OK mesmo com esse item em WARN. Exemplo típico: o SCA. |

<img src="img/regras/03-form.png" width="62%">

### 3.5 Prioridade e modo de resolução

Quando **várias regras casam com o mesmo item**, as regras são ordenadas por **prioridade (menor número primeiro)**, e o modo de cada regra decide como os conflitos são resolvidos. A resolução é feita **ação por ação**:

- **Primeira (padrão)**: para cada ação, vale a regra de menor prioridade que definiu aquela ação. Uma regra de prioridade 10 que só define "Não notificar" não afeta as demais ações das regras de prioridade 50.
- **Última**: para as ações definidas por essa regra, vale a última regra que definiu a ação.
- **Pior severidade**: entre todas as regras que definem severidade e casam com o item, vale a mais grave (CRIT > WARN > OK). É útil para "qualquer regra que diga que é crítico torna o item crítico".

Duas garantias valem sempre:

- **OFFLINE nunca é rebaixado.** Um host desligado continua aparecendo como offline, para que o operador saiba que não há coleta.
- **Item rebaixado para OK sai da lista** e é resolvido na próxima atualização, como nas regras de limiar.

<img src="img/regras/04-lista.png" width="100%">

### 3.6 Onde cada ação age no sistema

| Etapa | Onde no sistema | O que a regra de comportamento faz |
|---|---|---|
| Telemetria do agente | Ingestão | Ajusta a severidade gravada dos problemas e remove os itens que viraram OK |
| Coleta SNMP | Ingestão SNMP | Faz o mesmo, olhando o alvo SNMP (não o host coletor) |
| Notificação | Envio de alertas | Suprime o envio. Uma falha nas regras nunca impede a notificação: nesse caso, vale o padrão. |
| Chamado automático | Ponte monitoração → chamados | Bloqueia a abertura. O fechamento continua acontecendo quando o item volta a OK, para não deixar chamados abertos. |
| SLA | Relatórios de SLA | Tira o item do cálculo de disponibilidade |
| Saúde do host | Painéis e semáforos | Tira o item da piora do estado do host |

O fechamento automático do chamado depende de a transição para OK chegar à ponte. Por isso, um item bloqueado para chamado ("Não abrir") simplesmente não gera nada.

### 3.7 Simulador

No final da seção de regras de comportamento existe **"Simular regras com um host e um item"**. O administrador escolhe um host, um item e um estado de origem, e o sistema mostra quais regras casaram, em ordem de prioridade, e qual foi o resultado. Vale usar antes de salvar uma regra nova.

<img src="img/regras/05-sim.png" width="100%">

### 3.8 Cache

As regras de comportamento ficam em cache por **10 segundos** por banco, para não consultar o banco a cada item de cada telemetria. O cache é invalidado na hora em que se salva, ativa, desativa ou exclui uma regra. Por isso, uma mudança vale em até 10 segundos.

---

## 4. Exemplos práticos

### 4.1 Banco de dados do cliente "Banco": disco crítico em 95%

1. Na máquina, ajusta-se o disco `/dados` para WARN 70% / CRIT 95%. Isso é a camada "máquina".
2. Cria-se a regra de limiar "Banco · discos": Cliente = Banco, Host = `SRV-*`, Item = `disk.*`, Sentido = acima é pior, WARN 70, CRIT 90, prioridade 300.
3. O agente reporta 93%, o que dá WARN no agente, e a regra eleva para **CRIT**. O item fica marcado como "Banco · discos".

### 4.2 Impressora do cliente X: "Papel" não abre chamado nem notifica

1. Condições: Cliente = X, Categoria = impressora, Item = `papel`.
2. Ações: Severidade = Manter, Notificações = Não notificar, Chamados = Não abrir.
3. O item continua aparecendo na tela em WARN, mas ninguém é avisado nem recebe um chamado.

### 4.3 Switch SNMP de um cliente: só o coletor do site conta no SLA

1. Condições: Hosts (SNMP) = o alvo do switch, Item = `snmp.*`.
2. Ações: SLA = Fora do SLA, e a caixa "Não contar na saúde do host" marcada. O host coletor não fica vermelho por causa das portas do switch.

### 4.4 Cliente "Interno": nada notifica, mas tudo continua monitorado

1. Clientes = vazio (todos).
2. Exceção: Exceto clientes = Interno.
3. Ação: Notificações = Não notificar. Os itens do cliente Interno seguem visíveis, sem alertar ninguém.

### 4.5 Backup fora do SLA e sem chamado

Uma regra única para o item de backup:

1. Nome: "Backup fora do SLA e sem chamado", prioridade 100, modo "Primeira regra que casar vence".
2. Condições: Item (regex) `backup|Backup`.
3. Ações: Chamados automáticos = Não abrir, SLA = Fora do SLA.

No simulador, com qualquer host e estado WARN, o resultado aparece como "Não abrir chamado · Fora do SLA".

### 4.6 Servidor de e-mail: modo "Pior severidade"

Item = `service.*mail`, modo = Pior severidade. Se qualquer regra casar e disser CRIT, o item fica CRIT, independentemente da prioridade.

---

## 5. Resumo comparativo

| Aspecto | Regra de limiar | Regra de comportamento |
|---|---|---|
| Pergunta que responde | "Qual o nível certo para este número?" | "O que fazer com este item/host?" |
| Atua sobre | Itens com valor numérico (CPU, RAM, swap, TCP, discos) | Qualquer item ou host |
| Precedência | Padrão global < limiares da máquina < regra | Prioridade (menor primeiro) e modo (primeira, última, pior) |
| Pode mudar | Severidade (para cima ou para baixo, inclusive OK) | Severidade, notificação, chamado, SLA e saúde do host |
| Onde é aplicada | Servidor, na ingestão | Ingestão, envio de alertas, ponte de chamados e relatórios |
| Ferramenta de apoio | Tabela de regras e exclusão | Tabela de regras e simulador com host e item |

---

## 6. Boas práticas

- Use **poucas regras, bem nomeadas**. O nome aparece no item e no simulador.
- Prefira **regras de limiar** para números (discos, CPU, RAM) e **regras de comportamento** para políticas (o que notificar, o que abrir, o que contar).
- Antes de usar "Não notificar" em massa, simule com um host real.
- Se um item numérico não mudar de nível na tela depois de ajustar a máquina, confira se a **política chegou ao agente**. O painel da máquina mostra a última confirmação da política.
- Só administradores com permissão de editar a monitoração podem criar, alterar ou excluir regras. As ações ficam registradas na auditoria.

---

*Synapse Admin — GNU AGPL v3.0. Copyright (C) 2026 — Synapse Admin Project.*
