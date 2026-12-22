> **Backend de banco de dados:** somente PostgreSQL é suportado. Configure uma instância/schema PostgreSQL isolado para testes; não use o banco de produção.

# Manual de Uso do Synapse Admin

Este manual explica a operação diária de cada módulo do **Synapse Admin**, os controles de permissão por perfil e como os dados circulam entre as áreas do sistema.

---

## 1. Acesso, MFA, sessões e navegação

### 1.1 Perfis de usuário

| Perfil | Escopo de atuação | Restrições |
|---|---|---|
| **Administrador** | Acesso total a cadastros, credenciais, usuários, certificados, auditoria, manutenção, backup/restauração e recriação do banco. | Nunca sofre restrição por escopo de clientes. Não pode excluir a própria conta nem o último administrador ativo. |
| **Usuário (`operator`)** | Atua nos módulos liberados na matriz (**Sem acesso**, **Visualizar** ou **Criar/editar**). Pode receber permissões especiais (revelar senhas, excluir clientes/máquinas, registrar atividade via chamado, administrar chamados e receber alertas de pagamento) e escopo restrito a clientes selecionados. | Sem acesso a configurações administrativas do sistema nem gestão de contas. |
| **Visualizador de painéis** | Acesso somente à **Visão Geral de Clientes**, aos **Dashboards Personalizados** e ao **Painel Geral**, respeitando o escopo de clientes quando restrito. | Não acessa cadastros, detalhes de máquinas, dispositivos SNMP, agentes, relatórios ou configurações; não altera dashboards. A opção **Não deslogar por ociosidade** vem marcada por padrão e pode ser desativada na conta. |

### 1.2 Autenticação, sessões e alertas

Todas as contas exigem autenticação em dois fatores (**MFA TOTP**) no primeiro login, com cadastro via QR Code ou chave manual. Somente o administrador pode registrar exceção individual de MFA na edição da conta. Após 10 falhas de login em 15 minutos, o sistema aplica espera progressiva de até 15 minutos.

Usuários comuns têm limite próprio de ociosidade (`5`, `10`, `15`, `20`, `25`, `30` ou `35` minutos). O **Visualizador de painéis** pode ignorar esse limite com **Não deslogar por ociosidade**; por padrão, a opção fica marcada, mantendo o comportamento anterior. Se desmarcada, aplica-se o tempo limite da conta. MFA, logout, desativação e revogação administrativa continuam ativos. Ao selecionar uma página no menu lateral, os grupos expandidos se recolhem.

O **sino de alertas** no canto superior direito exibe o contador de avisos pendentes filtrados pelas permissões e pelo escopo de clientes do usuário logado. Ele concentra lembretes financeiros (faturas em 7 dias e contratos em 30 dias), abertura e respostas de chamados, novos cadastros, alertas de monitoramento e avisos administrativos (inconsistências de banco e cota de 90% da pasta de backup).

### 1.3 Proteção contra edição dupla (locks globais)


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

## 4. Máquinas e Acessos (`Máquinas` e `Acessos`)

### 4.1 Máquinas

Cada equipamento cadastrado em **Máquinas → Cadastrar/Editar** recebe automaticamente um identificador único por cliente de `ID0001` a `ID9999`. Use **Máquinas → Visualizar** para consultar o inventário. O campo de endereço aceita somente IPv4 ou IPv6 válidos em formato canônico (rejeita hostnames e CIDR). As listas são paginadas em 25, 50 ou 100 registros por página.

Para máquinas do tipo **Servidor**, o campo **Classificação de virtualização** permite definir **Virtualizador** (escolhendo Hyper-V, ProxMoX, VMWare, Xen, VirtuaBox, KVM ou Nutanix e associando VMs do mesmo cliente) ou **VM** (indicando qual virtualizador do cliente a hospeda). Na própria ficha da máquina, defina se ela ficará **Não monitorada**, **Monitorada via Agente Synapse (Go)** (com opção de atuar também como **Agente Coletor SNMP**) ou **Monitorada via SNMP (via Agente Coletor)**.

Cada máquina mantém um histórico próprio de **atividades técnicas** com data, hora de início, hora de fim e descrição de até 1.000 caracteres. Várias atividades podem ser registradas no mesmo dia; administradores podem corrigir atividades já lançadas com registro de valor anterior e novo na auditoria.

### 4.2 Acessos

O cadastro em **Acessos → Cadastrar/Editar** é exclusivo de administradores: selecione primeiro o cliente, depois a máquina associada e preencha sistema/serviço, endereço/URL, usuário, senha e observações. As senhas são cifradas com Fernet antes da gravação.

Em **Acessos → Visualizar**, as credenciais aparecem agrupadas como sub-itens de cada máquina, com a senha oculta em asteriscos. Administradores e usuários autorizados clicam em **Mostrar senha** para revelar o valor sob demanda; o clique gera evento na auditoria sem registrar o texto da senha.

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

Chamados podem ser abertos manualmente ou recebidos automaticamente pelo worker IMAP (`ticket_worker.py`) configurado em **Configurações → Chamados por Email**. O intervalo automático pode ser definido em **2, 5, 10, 15 ou 20 minutos**; o worker relê a configuração a cada ciclo. A sincronização manual continua disponível. Depois que as mensagens forem persistidas, o sistema marca cada mensagem como lida e a move para **Chamados Processados**, criando a pasta se necessário. Se o servidor não suportar `MOVE`, usa cópia e remoção por UID quando suportado; sem `UIDPLUS`, não executa expurgo global e a mensagem pode permanecer na origem para evitar apagar mensagens alheias.

Na chegada do e-mail, o sistema executa **triagem automática por domínio**: quando o domínio do remetente corresponde a exatamente um cliente, o vínculo é criado automaticamente; sem correspondência o chamado fica **Sem categorização**, e com mais de um cliente usando o mesmo domínio fica **Ambígua**. Respostas subsequentes na mesma conversa (cabeçalhos `In-Reply-To` ou `References` da mesma caixa IMAP) são anexadas como **comentário** no chamado existente; se o chamado já estiver Resolvido, Fechado, Cancelado ou Arquivado, a resposta é anexada sem reabrir o estado automaticamente.

Dentro do chamado existem três registros distintos para manter clareza nos relatórios:
- **Comentário:** anotação interna de andamento (não notifica o cliente automaticamente).
- **Atividade do chamado:** registro com data, hora início, hora fim e descrição (até 1.000 caracteres).
- **Registrar atividade na máquina:** ação explícita (para quem possui a permissão especial) que grava o serviço executado na ficha da máquina e oferece opção (desmarcada por padrão) de avisar o cliente por e-mail cadastrado e/ou Telegram.

Ao editar status, prioridade ou responsável, ou registrar uma atividade, pode-se marcar **Responder ao cliente**. A opção só aparece quando o chamado tem e-mail válido do solicitante, o SMTP está habilitado e o remetente SMTP corresponde à conta configurada no IMAP. A resposta é enviada após a gravação; uma falha de envio não desfaz a alteração ou atividade salva. Na fila, o filtro **Status** aceita vários estados ao mesmo tempo; sem seleção, exibe todos.

Administradores podem manter regras de classificação automática por endereço/domínio, assunto ou corpo em **Configurações → Chamados por Email**. Cada regra pode ser removida individualmente pelo botão **Remover regra salva**, inclusive se o cliente associado tiver sido removido; a remoção exige confirmação.

Abertura, movimentação da equipe, resolução, fechamento e cancelamento notificam os canais internos configurados (Telegram e/ou e-mail). Alterações isoladas de prioridade/status e triagem não geram notificações. Ao atribuir um responsável, ele recebe aviso no e-mail e/ou no Chat ID Telegram salvo em sua conta. Administradores podem editar todos os campos do chamado (gravando valor anterior e novo na auditoria e no histórico) e corrigir estados terminais mediante justificativa obrigatória. Usuários com permissão de administração de chamados podem arquivar, restaurar ou excluir chamados.

---

## 9. Monitoramento (`Monitoramento`)

Todos os painéis de monitoramento atualizam automaticamente a cada **1 minuto por padrão**, com caixa de seleção independente para mudar o intervalo ou pausar. O módulo reúne abas conforme as permissões da conta:

### 9.1 Visão Geral de Clientes

A aba **Visão Geral de Clientes** fica antes de **Dashboards Personalizados**. Ela abre o dashboard de visão geral que já existia para os clientes e aparece com esse nome na navegação de monitoração. Se houver mais de um cliente no escopo, use os filtros disponíveis para selecionar o cliente.

### 9.2 Dashboards Personalizados

Cada cliente pode ter múltiplas páginas em dois tipos de layout: **Grade** (grade interativa de 12 colunas com arrastar/soltar, redimensionamento e botão *Auto-organizar*) e **Mapa** (planta/topologia PNG, JPEG ou WebP até 4 MB com marcadores arrastáveis coloridos pelo status real).

O construtor universal de widgets da **Grade** é alimentado automaticamente por tudo o que os agentes coletaram nas máquinas (CPU, RAM, partições, serviços, processos, tráfego de rede, conexões TCP, os 77 checks `Synapse:` e suas métricas `perfdata`, varredura SNMP padrão e OIDs/tabelas SNMP personalizadas). Qualquer item pode ser exibido como **Gauge** (SVG centralizado), **Linear** (eixo temporal no horário real do sistema), **Barras**, **Semáforo** ou **KPI numérico**.

Para salas de operação (telão NOC), ative **Visualização rotativa** com tempo de troca configurável e utilize os botões **Tela cheia** (para rotação ou painel ativo) ou **Painel em tela cheia** (para uma página específica). A barra superior mostra, nesta ordem, **Synapse Admin**, cliente, painel, proporção, intervalo de atualização, controle de rotação e saída. O intervalo exibe somente o tempo configurado, sem relógio da última atualização.

### 9.3 Painel Geral e Detalhes da Máquina

O **Painel Geral** mostra cartões de saúde (`OK`, `WARN`, `CRIT`, `OFFLINE`) dos hosts monitorados do cliente, incluindo máquinas por agente e dispositivos SNMP. É possível escolher até três itens monitorados para aparecer em cada cartão; as preferências são mantidas no banco mesmo após mudanças nas regras do agente.

Em **Detalhes da Máquina**, os cartões de Uptime, Load, RAM, Rede RX/TX (com autoescala KB/s → MB/s → GB/s → TB/s) e Conexões TCP ajustam-se automaticamente ao conteúdo. O operador escolhe qual partição representa o **Disco crítico** da máquina (também persistido no banco) e navega por seis sub-abas: **Serviços**, **Processos** (nomes reais atualizados), **Atualizações, Segurança e Plugins**, **Conexões e Portas TCP**, **Inventário de Hardware** (discos em GB/TB) e **Histórico de Eventos**.

### 9.4 Dispositivos SNMP, Agentes/Chaves e Relatórios de Monitoração

A aba **Dispositivos SNMP** exibe equipamentos monitorados por SNMP, suas interfaces (IF-MIB) e resultados de OIDs/MIBs personalizados (`GET` e `WALK`). Um dispositivo SNMP cadastrado via coletor é um host pertencente ao cliente: aparece nos contextos de monitoramento e dashboards como host SNMP e segue as permissões/escopo daquele cliente. Ele não é, porém, uma máquina com agente e não executa plugins locais; a consulta acontece pelo agente coletor, que deve ser a máquina à qual plugins locais são atribuídos.

A aba **Agentes, Chaves e SNMP** (administradores e editores) concentra geração de tokens, rotação/revogação de chaves, políticas granulares (por serviço, disco e processo), alvos SNMP, Biblioteca de MIBs, modelos prontos Synapse e gestão de releases. Modelos podem ser editados antes de serem salvos; versões editadas recebem `.editado` no nome e ficam inativas até revisão e habilitação. É possível **ocultar ou reexibir uma máquina nos painéis de monitoração**: a confirmação afeta somente painéis e relatórios, sem alterar o cadastro, o tipo configurado (Agente/SNMP), as chaves, os agentes ou a coleta. Alvos SNMP e coleta de máquinas coletoras continuam ativos. Para alterar o tipo de monitoração, use **Máquinas → Cadastrar/Editar**; essa escolha permanece independente da visibilidade nos painéis.

Em **Monitoração → Agentes, Chaves e SNMP → Modelos Synapse + Checks DNS/TCP/TLS/HTTP/SSH**, os checks ficam no início da aba, ao lado dos modelos de monitoração; cada protocolo tem formulário próprio e o SSH tem sua própria subaba. **TCP** apenas tenta conectar à porta informada (não envia dados nem faz handshake TLS); **TLS** negocia TLS e valida certificado/nome do host. Os checks SSH exigem host, porta, usuário de privilégio mínimo, timeout de 1–10 segundos, fingerprint SHA-256 fixada e senha ou chave privada OpenSSH/PEM sem passphrase. O agente não abre prompts: a fingerprint deve ser obtida e comparada com inventário ou canal independente confiável antes da primeira execução. `ssh-keyscan -p 22 servidor.interno | ssh-keygen -lf - -E sha256` pode mostrar fingerprints anunciadas pelo host, mas, sozinho, não prova a identidade do servidor e não substitui essa comparação. Uma chave diferente causa falha fechada; não há aceite TOFU automático. Destinos SSH RFC1918 podem ser usados para servidores internos; loopback e endereços link-local, multicast ou não especificados são recusados. O agente limita cada configuração a oito checks SSH, até 32 KiB por chave e comandos de leitura fixos (`uptime`, `df -P`, `free -m` ou `systemctl is-active` com unidade validada); comandos livres não são aceitos. A credencial fica cifrada no banco e em um blob local AES-GCM no arquivo do agente, que usa permissões restritas no sistema operacional; a chave de sessão do agente também é armazenada nesse arquivo, portanto a cifragem local não protege contra alguém que consiga ler o próprio `config.json`. Senhas, chaves e saída completa não aparecem nos resultados ou na auditoria. A política é entregue dentro do canal autenticado/cifrado existente. Se possível, use chave dedicada e conta remota somente de leitura; a pinagem da chave do servidor SSH é obrigatória e não há opção de ignorar a validação.

Os modelos Synapse agora incluem verificações novas de capacidade de conexões de PostgreSQL, MySQL/MariaDB e sessões Oracle; bancos SQL Server fora de `ONLINE`; DNS para servidor escolhido; handshake SMTP sem envio de mensagem; estatísticas de Memcached; broker MQTT sem publicação; readiness de Kubernetes; inventário de instâncias, armazenamento e bancos gerenciados AWS/Azure/Google Cloud; consulta de custo acumulado (AWS Cost Explorer, Azure Consumption e export de faturamento GCP no BigQuery); nós/VMs QEMU/containers LXC Proxmox; e inventário de VMs/datastores VMware vSphere. Não são criados novos modelos para métricas já coletadas nativamente pelo agente (CPU, memória, discos, serviços, processos, atualizações, SMART, Docker, Ceph, MongoDB, Redis, NTP, fila Postfix, SNMP genérico e outros checks já existentes). Os perfis SNMP de MikroTik, Cisco, FortiGate, APC/UPS e impressoras continuam na Biblioteca de MIBs; foram acrescentados também perfis Juniper/BGP4 e UPS-MIB padrão.

Quando aplicável, os limiares **WARN/CRIT** podem ser definidos nos campos exibidos ao escolher o modelo; os valores são gravados no script do plugin. Os limiares de custo usam a moeda da conta e começam em valores de exemplo (1000/2000): ajuste-os ao orçamento e à moeda antes de atribuir o modelo. Para métricas em que limites não têm significado (por exemplo, contagem de recursos descobertos), não são exibidos limiares. Versões editadas são salvas inativas com sufixo `.editado` até revisão e habilitação. As verificações usam consultas de leitura, exceto abertura/encerramento de sessões temporárias de API para autenticação; não alteram recursos monitorados. Não coloque senhas ou tokens no código do plugin: prefira arquivos de credenciais com ACL restrita, Oracle Wallet/autenticação integrada ou identidade gerenciada do provedor. Dependendo do modelo, o agente precisa ter no host o cliente correspondente (`psql`, `mysql`/`mariadb`, `sqlplus`, `sqlcmd`, `kubectl`, AWS/Azure/Google CLI, `bq` ou `govc`) e credenciais/permissões somente de leitura. O agente precisa ser reiniciado ou receber novamente o ambiente do serviço após configurar variáveis/credenciais.

Para executar um plugin, o administrador deve habilitá-lo no catálogo e atribuí-lo explicitamente a uma ou mais máquinas com agente ativo. A política assinada e criptografada é obtida pelo canal agente/servidor; o agente valida assinatura e SHA-256, mantém o arquivo gerenciado em `managed_plugins/` e executa-o localmente no host, sem sandbox. O script pode acessar ou modificar recursos que estejam ao alcance da conta do serviço do agente. Timeout, limite de saída, triagem estática e assinatura não isolam o código nem garantem que ele seja seguro. Execute o agente com uma conta de serviço dedicada e privilégios mínimos, limite o acesso dessa conta a arquivos, processos e credenciais, revise o código e teste-o em host descartável antes de atribuí-lo.

Desabilitar ou remover um plugin, ou retirar sua atribuição, atualiza a política entregue ao agente. Ao receber a próxima política autenticada, o agente deixa de executá-lo e apaga o arquivo gerenciado que ficou desatribuído ou revogado. Se a máquina estiver offline, ela mantém o arquivo local até voltar a contatar o servidor; nenhuma remoção remota é instantânea enquanto não houver comunicação.

Em **Alertas de monitoramento por Telegram e E-mail**, use **Regras de notificação** para escolher escopo host, serviço ou SNMP; aplicar a todos os hosts ou a um host específico; enviar imediatamente, agrupar até uma quantidade de eventos ou agrupar por uma janela de segundos; silenciar o alvo; e suprimir notificações durante flapping, definido por quantidade mínima de transições em uma janela de tempo. Regras específicas prevalecem sobre regras globais do mesmo escopo. O buffer é persistente, tenta novamente após falhas e envia lotes consolidados. O sino interno continua independente e sinaliza alterações críticas/atenção do estado agregado do host.

Na mesma aba, um administrador pode solicitar ou cancelar a atualização do agente para um host ativo e conectado recentemente. A atualização usa exclusivamente o release publicado para o sistema operacional/arquitetura detectados, validado por tamanho e SHA-256 autenticados na política cifrada e assinada; apenas o executável é substituído, preservando `config.json`, identidade e chaves. Atualizações exigem confirmação explícita na interface.

A aba **Relatórios de Monitoração** gera PDFs personalizados por cliente, máquinas específicas, serviços ou um serviço específico em todas as máquinas em que ele existir.

---

## 10. Minha Empresa e Configurações

Em **Minha Empresa**, mantenha atualizados razão social, nome fantasia, CNPJ e endereço da sua prestadora, pois esses dados compõem os relatórios e propostas.

O menu **Configurações** reúne todas as rotinas administrativas:

| Submenu | Função |
|---|---|
| **Usuários** | Gestão de contas, perfis, matriz de módulos, permissões especiais, tempo de inatividade, exceção de MFA, Chat ID Telegram e escopo restrito por cliente. Alterações de permissão encerram as sessões ativas da conta. |
| **Certificados HTTPS** | Upload de certificado PEM/chave privada ou geração e renovação de certificado autoassinado de 365 dias. |
| **Email do sistema** | Conta SMTP/OAuth2 centralizada reutilizada por Propostas, Financeiro, Chamados e Monitoramento. |
| **Chamados por Email** | Configuração IMAP (conta comum, Google, Microsoft 365 ou OAuth2 genérico), sincronização automática em 2, 5, 10, 15 ou 20 min, teste somente leitura e sincronização manual. |
| **Configuração do Telegram** | Cadastro de múltiplos perfis nomeados de bot (token cifrado + Chat ID numérico) reutilizados por Chamados e Monitoramento. |
| **Notificações internas dos Chamados** | Seleção dos perfis de Telegram e da lista interna de e-mails para eventos de chamados. |
| **Backup e Restauração** | Backup manual `.enc` e automático dos bancos principal e de telemetria; **Modo de manutenção** obrigatório para restaurar. Os novos arquivos usam o formato v2; backups legados v1 restauram somente o banco principal. Interrompa os agentes antes de restaurar para evitar gravações concorrentes. **Recriar banco** exige digitar `RECRIAR` e salva backup prévio. A página também oferece política de 90% da pasta e expurgo auditado de auditoria com mais de 5 anos. |
| **Personalizar Interface** | Alternância entre tema escuro (padrão) e claro com 6 paletas cada, salva no perfil do usuário. |
| **Licenças** | Informações sobre a licença GNU AGPL-3.0 e o código-fonte correspondente. |
A aba também inclui **Parear agente de monitoração ou snmp em máquina cadastrada**. O botão **Varrer banco por flags de monitoração sem coleta ativa** identifica configurações de Agente sem registro funcional, com token expirado/revogado, ou SNMP sem coletor/configuração válidos, e as disponibiliza para correção. A varredura não altera o cadastro automaticamente. A correção por agente cria ou reemite token; a correção SNMP seleciona um coletor do mesmo cliente e salva credenciais criptografadas, sem token próprio para o equipamento-alvo.
Em **Detalhes da Máquina → Atualizações, Segurança e Plugins → Logs de Segurança do Sistema**, usuários com permissão de edição da monitoração podem marcar cada ocorrência como **Confirmado** ou **Reconhecido**. A marcação vale apenas para aquela ocorrência; aumentos posteriores nas contagens agregadas criam eventos novos e continuam sendo alertados. Por privacidade, o agente envia contagens agregadas e não transmite linhas completas, usuários ou endereços IP dos logs.
