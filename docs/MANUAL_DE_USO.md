# Manual de Uso do Synapse Admin

Este manual explica a operação diária de cada módulo do **Synapse Admin**, os controles de permissão por perfil e como os dados circulam entre as áreas do sistema.

---

## 1. Acesso, MFA, sessões e navegação

### 1.1 Perfis de usuário

| Perfil | Escopo de atuação | Restrições |
|---|---|---|
| **Administrador** | Acesso total a cadastros, credenciais, usuários, certificados, auditoria, manutenção, backup/restauração e recriação do banco. | Nunca sofre restrição por escopo de clientes. Não pode excluir a própria conta nem o último administrador ativo. |
| **Usuário (`operator`)** | Atua nos módulos liberados na matriz (**Sem acesso**, **Visualizar** ou **Criar/editar**). Pode receber permissões especiais (revelar senhas, excluir clientes/máquinas, registrar atividade via chamado, administrar chamados e receber alertas de pagamento) e escopo restrito a clientes selecionados. | Sem acesso a configurações administrativas do sistema nem gestão de contas. |
| **Visualizador (`viewer`)** | Consulta apenas os módulos autorizados para visualização, respeitando o escopo de clientes quando restrito. | Sem edição, sem revelação de senhas, sem auditoria e sem metadados do SQLite. |

### 1.2 Autenticação, sessões e alertas

Todas as contas exigem autenticação em dois fatores (**MFA TOTP**) no primeiro login, com cadastro via QR Code ou chave manual. Somente o administrador pode registrar exceção individual de MFA na edição da conta. Após 10 falhas de login em 15 minutos, o sistema aplica espera progressiva de até 15 minutos.

Cada usuário tem um limite próprio de ociosidade (`5`, `10`, `15`, `20`, `25`, `30` ou `35` minutos). Como a sessão autenticada é validada por cookie persistente no SQLite, recarregar a página dentro do prazo não desconecta o operador. Ao entrar em uma nova sessão, todos os grupos de menu da barra lateral começam recolhidos; clique no nome do grupo para expandir ou recolher.

O **sino de alertas** no canto superior direito exibe o contador de avisos pendentes filtrados pelas permissões e pelo escopo de clientes do usuário logado. Ele concentra lembretes financeiros (faturas em 7 dias e contratos em 30 dias), abertura e respostas de chamados, novos cadastros, alertas de monitoramento e avisos administrativos (inconsistências de banco e cota de 90% da pasta de backup).

### 1.3 Proteção contra edição dupla (locks globais)

Ao abrir um registro para edição ou cadastro em **Clientes**, **Máquinas**, **Acessos**, **Chamados** ou **Financeiro**, o sistema cria um bloqueio no SQLite para a sessão atual com **tempo de abandono configurável de 1 a 15 minutos** (padrão 15 minutos, ajustável pelo administrador em **Configurações → Usuários**). Se o item ficar aberto sem nenhuma ação durante esse prazo, o sistema libera automaticamente o formulário e o lock no banco — tanto na própria sessão quanto para outros usuários — destravando novamente os demais itens daquela categoria e registrando o evento na auditoria. Enquanto uma edição estiver aberta, o topo da tela exibe o tempo restante até a liberação automática e o atalho **Liberar edição atual**.

---

## 2. Visão Geral

A tela **Visão Geral** apresenta apenas estatísticas agregadas, sem expor nomes de clientes ou equipamentos individuais. Ela mostra o total de clientes, a distribuição anônima de máquinas por cliente, o resumo de sistemas operacionais e duas seções separadas para **serviços cadastrados** e **acessos cadastrados**. Quando a conta possui restrição por clientes selecionados, os números refletem apenas os clientes autorizados.

---

## 3. Clientes (`Clientes → Cadastrar/Editar` e `Visualizar`)

Em **Clientes → Cadastrar/Editar**, clique no botão superior para abrir um novo cadastro ou em **Editar** em um registro existente. O sistema valida os dígitos verificadores de **CPF** e **CNPJ** (inclusive CNPJ alfanumérico) e armazena datas de vencimento (`DD/MM/AAAA`) e valores padronizados.

Cadastre quantos **e-mails adicionais** forem necessários com rótulo de finalidade (como *Financeiro*, *Técnico* ou *Gerência*), pois eles alimentam o envio de propostas e os avisos de chamados. Preencha também os **domínios do cliente** (até 50 domínios separados por vírgula ou espaço) para habilitar a triagem automática de chamados recebidos por IMAP.

Na mesma ficha ficam o tipo e vencimento do contrato, SLA, mensalidade, forma de pagamento preferida, **dia fixo mensal de vencimento da fatura** (1 a 31; meses mais curtos usam o último dia do mês), **dados fiscais para NFS-e**, preferências de notificação (e-mail e/ou Chat ID numérico do Telegram) e observações de até 5.000 caracteres.

Em **Clientes → Visualizar**, a equipe consulta os dados sem risco de alteração e conta com botões próprios para abrir os campos de emissão de notas e observações.

---

## 4. Máquinas e Acessos (`Cadastrar` e `Visualizar`)

### 4.1 Máquinas

Cada equipamento cadastrado em **Cadastrar → Máquinas** recebe automaticamente um identificador único por cliente de `ID0001` a `ID9999`. O campo de endereço aceita somente IPv4 ou IPv6 válidos em formato canônico (rejeita hostnames e CIDR). As listas são paginadas em 25, 50 ou 100 registros por página.

Para máquinas do tipo **Servidor**, o campo **Classificação de virtualização** permite definir **Virtualizador** (escolhendo Hyper-V, ProxMoX, VMWare, Xen, VirtuaBox, KVM ou Nutanix e associando VMs do mesmo cliente) ou **VM** (indicando qual virtualizador do cliente a hospeda). Na própria ficha da máquina, defina se ela ficará **Não monitorada**, **Monitorada via Agente Synapse (Go)** (com opção de atuar também como **Agente Coletor SNMP**) ou **Monitorada via SNMP (via Agente Coletor)**.

Cada máquina mantém um histórico próprio de **atividades técnicas** com data, hora de início, hora de fim e descrição de até 1.000 caracteres. Várias atividades podem ser registradas no mesmo dia; administradores podem corrigir atividades já lançadas com registro de valor anterior e novo na auditoria.

### 4.2 Acessos

O cadastro em **Cadastrar → Acessos** é exclusivo de administradores: selecione primeiro o cliente, depois a máquina associada e preencha sistema/serviço, endereço/URL, usuário, senha e observações. As senhas são cifradas com Fernet antes da gravação.

Em **Visualizar → Acessos**, as credenciais aparecem agrupadas como sub-itens de cada máquina, com a senha oculta em asteriscos. Administradores e usuários autorizados clicam em **Mostrar senha** para revelar o valor sob demanda; o clique gera evento na auditoria sem registrar o texto da senha.

---

## 5. Relatórios (`Relatórios`)

O módulo gera PDFs padronizados em **A4 (paisagem)** para download. Na seção **Personalização do relatório**, salve o título padrão, o nome da empresa e um logo opcional (PNG ou JPEG até 2 MB). Essa identidade visual é reutilizada nas propostas comerciais e nos relatórios de monitoração.

Os **relatórios gerais** cobrem resumo executivo, estatísticas da Visão Geral com gráficos, inventário de máquinas (com inclusão opcional de atividades por período), contratos e projeção anual de mensalidades (calculada até o vencimento de cada contrato, ou até 31/12 do ano corrente quando sem vencimento, com pro-rata diário).

Os **relatórios individuais por cliente** abrangem contrato e valores, todas as máquinas ou máquinas escolhidas, estatísticas com gráficos de SO/serviços e relatório exclusivo de atividades por período. Quem tem permissão para ver acessos pode incluí-los junto às máquinas (sistema, usuário, URL e observações); senhas nunca são consultadas nem impressas no PDF. Exportações acima de 5.000 máquinas são bloqueadas para impedir PDFs parciais.

---

## 6. CRM e Propostas Comerciais (`CRM → CRM` e `CRM → Propostas`)

O **CRM** gerencia o pipeline comercial nas etapas **Novo**, **Qualificação**, **Proposta**, **Negociação**, **Ganho** e **Perdido** (etapa Perdido exige motivo). Leads podem ser criados antes do cadastro do cliente e vinculados depois sem alterar o cadastro de clientes. Cada oportunidade registra responsável, origem, probabilidade, previsão ponderada, valor estimado e agenda de atividades comerciais. Valores do CRM são comerciais e não geram lançamentos financeiros.

Em **Propostas**, toda proposta pertence a um cliente já cadastrado e pode ser de **Serviço Pontual** (valor único) ou **Serviço Recorrente** (mensalidade, prazo de 1 a 120 meses e horas incluídas opcionais), com aritmética exata em centavos. Qualquer proposta enviada ou aceita pode ser usada como modelo para um novo rascunho independente sem alterar o original, com campo de objetivo/resumo de até 2.000 caracteres.

O PDF sai em **A4 vertical (retrato)** por padrão (com opção de paisagem) e cada edição gera uma **revisão imutável** com hash SHA-256. O envio usa a conta SMTP cadastrada e só aceita e-mails do cliente. Quando `PUBLIC_APP_URL` está configurado no `.env`, a proposta pode acompanhar um **link público de aceite de uso único**: abrir ou recarregar a página não consome o token; o aceite só é registrado após o preenchimento de nome, cargo/função, e-mail e confirmação explícita do signatário. Novas revisões ou reenvios invalidam links anteriores não utilizados.

---

## 7. Financeiro (`Financeiro`)

Acessível nos níveis **Sem acesso**, **Somente visualização** e **Acesso completo**, o módulo organiza a gestão financeira em sete abas:

| Aba | Função operacional |
|---|---|
| **Faturas e NFS-e** | Dividida em *Cadastrar nova fatura/NFS-e*, *Visualizar cadastradas* e *Editar/remover cadastradas*. Prioriza automaticamente os dados fiscais do cliente e cifra dados sensíveis de cobrança (link, código de barras, chave PIX). Opera como rascunho e acompanhamento manual; faturas conciliadas exigem desfazer a conciliação antes da remoção. |
| **Contratos e cobranças** | Acompanhamento dos contratos ativos com valores de mensalidade ocultos por padrão até o clique explícito de revelação. |
| **Entradas e saídas** | Lançamento manual de receitas e despesas com categoria e forma de pagamento. |
| **Importar OFX** | Leitura de extratos `.ofx` (até 10 MB) com revisão prévia e bloqueio de duplicatas por `FITID` + hash da conta. |
| **Reconciliação** | Vínculo um-para-um entre transação OFX e fatura em aberto (valor exato) ou lançamento manual equivalente, evitando dupla contagem no caixa. Permite desfazer vínculos com auditoria. |
| **Meios de pagamento** | Cadastro, ativação, desativação e remoção de formas de pagamento (Boleto, PIX, Transferência, Cartão, Débito automático etc.) sem afetar registros históricos. |
| **Relatórios financeiros** | Geração de PDF financeiro iniciando no mês-calendário anterior completo (1º ao último dia), com período personalizável. |

---

## 8. Chamados (`Chamados`)

Chamados podem ser abertos manualmente ou recebidos automaticamente pelo worker IMAP (`ticket_worker.py`) configurado em **Configurações → Chamados por Email**. A leitura usa modo somente leitura (`BODY.PEEK[]`), sem apagar nem alterar mensagens da caixa postal.

Na chegada do e-mail, o sistema executa **triagem automática por domínio**: quando o domínio do remetente corresponde a exatamente um cliente, o vínculo é criado automaticamente; sem correspondência o chamado fica **Sem categorização**, e com mais de um cliente usando o mesmo domínio fica **Ambígua**. Respostas subsequentes na mesma conversa (cabeçalhos `In-Reply-To` ou `References` da mesma caixa IMAP) são anexadas como **comentário** no chamado existente; se o chamado já estiver Resolvido, Fechado, Cancelado ou Arquivado, a resposta é anexada sem reabrir o estado automaticamente.

Dentro do chamado existem três registros distintos para manter clareza nos relatórios:
- **Comentário:** anotação interna de andamento (não notifica o cliente automaticamente).
- **Atividade do chamado:** registro com data, hora início, hora fim e descrição (até 1.000 caracteres).
- **Registrar atividade na máquina:** ação explícita (para quem possui a permissão especial) que grava o serviço executado na ficha da máquina e oferece opção (desmarcada por padrão) de avisar o cliente por e-mail cadastrado e/ou Telegram.

Abertura, movimentação da equipe, resolução, fechamento e cancelamento notificam os canais internos configurados (Telegram e/ou e-mail). Alterações isoladas de prioridade/status e triagem não geram notificações. Ao atribuir um responsável, ele recebe aviso no e-mail e/ou no Chat ID Telegram salvo em sua conta. Administradores podem editar todos os campos do chamado (gravando valor anterior e novo na auditoria e no histórico) e corrigir estados terminais mediante justificativa obrigatória. Usuários com permissão de administração de chamados podem arquivar, restaurar ou excluir chamados.

---

## 9. Monitoramento (`Monitoramento`)

Todos os painéis de monitoramento atualizam automaticamente a cada **1 minuto por padrão**, com caixa de seleção independente para mudar o intervalo ou pausar. O módulo reúne até seis abas conforme as permissões da conta:

### 9.1 Dashboards Personalizados

Cada cliente pode ter múltiplas páginas em dois tipos de layout: **Grade** (grade interativa de 12 colunas com arrastar/soltar, redimensionamento e botão *Auto-organizar*) e **Mapa** (planta/topologia PNG, JPEG ou WebP até 4 MB com marcadores arrastáveis coloridos pelo status real).

O construtor universal de widgets da **Grade** é alimentado automaticamente por tudo o que os agentes coletaram nas máquinas (CPU, RAM, partições, serviços, processos, tráfego de rede, conexões TCP, os 77 checks `Synapse:` e suas métricas `perfdata`, varredura SNMP padrão e OIDs/tabelas SNMP personalizadas). Qualquer item pode ser exibido como **Gauge** (SVG centralizado), **Linear** (eixo temporal no horário real do sistema), **Barras**, **Semáforo** ou **KPI numérico**.

Para salas de operação (telão NOC), ative **Visualização rotativa** com tempo de troca configurável e utilize os botões **Tela cheia** (para rotação ou painel ativo) ou **Painel em tela cheia** (para uma página específica). Em tela cheia, barra lateral, cabeçalho e abas ficam ocultos, e uma barra compacta no topo oferece **Pausar/Iniciar rotação** (quando houver mais de uma página) e **Sair da tela cheia** tanto no modo de painel único quanto durante a rotação.

### 9.2 Painel Geral (Semáforos) e Detalhes da Máquina

O **Painel Geral (Semáforos)** mostra cartões de saúde (`OK`, `WARN`, `CRIT`, `OFFLINE`) de todas as máquinas monitoradas do cliente, permitindo escolher qual item específico aparece no semáforo de cada máquina — preferência persistida no banco mesmo após mudanças nas regras do agente.

Em **Detalhes da Máquina**, os cartões de Uptime, Load, RAM, Rede RX/TX (com autoescala KB/s → MB/s → GB/s → TB/s) e Conexões TCP ajustam-se automaticamente ao conteúdo. O operador escolhe qual partição representa o **Disco crítico** da máquina (também persistido no banco) e navega por seis sub-abas: **Serviços**, **Processos** (nomes reais atualizados), **Atualizações, Segurança e Plugins**, **Conexões e Portas TCP**, **Inventário de Hardware** (discos em GB/TB) e **Histórico de Eventos**.

### 9.3 Dispositivos SNMP, Agentes/Chaves e Relatórios de Monitoração

A aba **Dispositivos SNMP** exibe equipamentos monitorados por SNMP, suas interfaces (IF-MIB) e resultados de OIDs/MIBs personalizados (`GET` e `WALK`).

A aba **Agentes, Chaves e SNMP** (administradores e editores) concentra: geração de tokens de pareamento, revogação e renegociação de chaves sem perda de histórico, políticas granulares (por serviço, disco e processo), gerenciamento de alvos SNMP e da **Biblioteca de MIBs** (perfis MikroTik, Cisco IOS, FortiGate, APC, Printer-MIB e importação de `.mib`/`.my`), **Alertas (Telegram/E-mail)** com escolha de severidades, aviso de recuperação (`OK`) e cooldown anti-flood, e **Plugins de Monitoração** (modelos prontos Synapse, scripts personalizados e importação **experimental** de `.mkp` de `exchange.checkmk.com`).

A aba **Relatórios de Monitoração** gera PDFs personalizados por cliente, máquinas específicas, serviços ou um serviço específico em todas as máquinas em que ele existir.

---

## 10. Minha Empresa e Configurações

Em **Minha Empresa**, mantenha atualizados razão social, nome fantasia, CNPJ e endereço da sua prestadora, pois esses dados compõem os relatórios e propostas.

O menu **Configurações** reúne todas as rotinas administrativas:

| Submenu | Função |
|---|---|
| **Certificados HTTPS** | Upload de certificado PEM/chave privada ou geração e renovação de certificado autoassinado de 365 dias. |
| **Usuários** | Gestão de contas, perfis, matriz de módulos, permissões especiais, tempo de inatividade, exceção de MFA, Chat ID Telegram e escopo restrito por cliente. Alterações de permissão encerram as sessões ativas da conta. |
| **Auditoria** | Consulta e exportação PDF (até 5.000 eventos), **Auditar segurança do sistema** (permissões, SQLite, `.env`, Fernet e TLS) e **Verificar inconsistências do banco** (checagem manual de referências, documentos, datas, IPs e conciliações). |
| **Backup e restauração** | Backup manual `.enc`, **Modo de manutenção** (obrigatório para restaurar), **Recriar banco** (logo abaixo de manutenção; exige digitar `RECRIAR` e salva backup prévio preservando contas e auditoria), agendamento de **Backup automático** com política de 90% da pasta e expurgo auditado de auditoria com mais de 5 anos. |
| **Chamados por Email** | Configuração IMAP (conta comum, Google, Microsoft 365 ou OAuth2 genérico), intervalo do worker (1 a 30 min), teste somente leitura e sincronização manual. |
| **Configuração do Telegram** | Cadastro de múltiplos perfis nomeados de bot (token cifrado + Chat ID numérico) reutilizados por Chamados e Monitoramento. |
| **Notificações internas de chamados** | Seleção dos perfis de Telegram e da lista interna de e-mails para eventos de chamados. |
| **Configuração de e-mail** | Conta SMTP/OAuth2 centralizada reutilizada por Propostas, Financeiro, Chamados e Monitoramento. |
| **Personalizar interface** | Alternância entre tema escuro (padrão) e claro com 6 paletas cada, salva no perfil do usuário. |
