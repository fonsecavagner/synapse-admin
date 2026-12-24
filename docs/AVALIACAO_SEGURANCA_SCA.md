# Avaliação de Segurança (SCA · CIS Benchmark Nível 1)

Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project · Licenciado sob AGPL-3.0.

## O que é

O SCA (Security Configuration Assessment) do Synapse Admin mede a saúde de segurança das máquinas gerenciadas pelo agente. O agente SynapseAgent executa no próprio host, de forma **somente leitura**, um catálogo de verificações baseado no **CIS Benchmark Nível 1** (Center for Internet Security). Cada verificação vira um **item monitorado** no módulo de Monitoração, com estado OK, WARN, CRIT ou UNKNOWN, e participa de todas as funções que já existem para itens: painéis, histórico, regras de notificação, Telegram, e-mail e abertura e fechamento automático de chamados.

O objetivo é o mesmo de ferramentas de auditoria de configuração usadas por agentes SIEM/HIDS (como o SCA do Wazuh), porém integrado ao Synapse Admin: sem servidor adicional, sem console separado e com a mesma conta e o mesmo painel usados para monitorar CPU, disco, serviços e SNMP.

O SCA **não corrige** nada. Ele identifica o desvio em relação ao benchmark, mostra a remediação recomendada e avisa o responsável. Correções continuam sendo uma decisão e uma ação do administrador.

## Vantagens

| Vantagem | Como funciona no Synapse Admin |
|---|---|
| Detecção de configurações inseguras | 52 regras Linux e 16 regras Windows do CIS Nível 1 (SSH, kernel, senhas, permissões, SUID/SGID, auditd, firewall, Defender, SMBv1, RDP, BitLocker, UAC). |
| Uma só tela | O resultado aparece como itens `SCA: …` na máquina, nos painéis, nos relatórios e na Visão Geral de Clientes. |
| Chamados automáticos | Falhas podem abrir chamado para o cliente (usando as regras de "Pode abrir/fechar chamados") e fechar quando voltam a OK. |
| Menos falsos positivos | Aprendizado de comportamento, exceções por valor observado e reconhecimento de falha avaliada. |
| Custo mínimo | Padrão de 1 execução por dia, cerca de 1 segundo de CPU por execução em uma máquina típica. |
| Zero dependências extras | Os verificadores são scripts embutidos no binário do agente e usam apenas ferramentas padrão de cada sistema operacional. |
| Segurança do próprio SCA | Somente leitura, sem shell arbitrário, política assinada e cifrada pelo mesmo canal da telemetria, saída limitada e sanitizada no servidor. |
| Multi-cliente | Pontuação por máquina, exceções por máquina e visão restrita pelo escopo de clientes do usuário. |

## Arquitetura

```
Servidor (Synapse Admin)                     Agente (SynapseAgent ≥ 1.3.0)
────────────────────────                     ────────────────────────────
sca_catalog.py  (catálogo CIS N1)            resposta da telemetria
security_sca.py → build_sca_policy  ───────▶  config.SCA (selado em disco)
   │ (regras + ajustes por máquina)            daemon/sca.go: executa no intervalo
   │                                            collector/sca.go + sca_unix.sh / sca_windows.ps1
   │  telemetria cifrada (campo "sca")  ◀───── payload.SCA (SCARun)
security_sca.py → process_sca_run
   ├─ sca_runs / sca_rule_results / sca_observations (schema telemetry)
   ├─ itens "SCA: …" em monitoring_service_latest → transições e notificações
   ├─ alertas sca_warn/sca_crit e security_alert_events
   └─ aprendizado e exceções (schema app)
```

O catálogo fica no servidor (`sca/linux-cis-l1.json` e `sca/windows-cis-l1.json`). O agente recebe apenas regras do catálogo, com os argumentos já validados. O agente não aceita regras arbitrárias, não recebe código executável e não aceita comandos livres. A política é enviada cifrada com a mesma chave de sessão da telemetria e selada no disco do agente.

## Como uma verificação é executada

1. O servidor escolhe o perfil do sistema operacional do agente (`linux-cis-l1` ou `windows-cis-l1`) e remove as regras desativadas para aquela máquina.
2. O agente grava o perfil em um diretório de trabalho privado, executa o verificador embutido (`sh` ou `powershell.exe -ExecutionPolicy Bypass -NoProfile`) com um limite de 150 segundos e limite de 1 MiB de saída.
3. Cada regra devolve PASS, FAIL ou UNKNOWN com um detalhe curto. Os valores observados (por exemplo, `22/tcp 0.0.0.0 (sshd)`) são enviados para itens aprendíveis.
4. O resultado volta na telemetria seguinte, com duração, pontuação e o hash da política aplicada.
5. No servidor, cada regra vira o item `SCA: <título>`:

| Resultado da regra | Estado do item | Observação |
|---|---|---|
| PASS | OK | O item fica verde no painel. |
| FAIL em regra `CRIT` | CRIT | Ex.: root com login SSH direto, conta com senha vazia, SMBv1 ativo. |
| FAIL em regra `WARN` | WARN | Ajustável para CRIT por máquina. |
| UNKNOWN | UNKNOWN | Não é tratado como falha: falta permissão, ferramenta ausente ou valor não resolvido. |
| Coberto por exceção | OK | Detalhe informa que existe uma exceção. |
| Falha reconhecida | OK | Permanece OK enquanto o detalhe não mudar. |

A pontuação da máquina é `100 × OK / (OK + falhas)`. Itens UNKNOWN não entram no cálculo.

## Frequência e custo de processamento

O padrão é **1 execução por dia**. O administrador pode escolher 2, 3 ou 4 execuções por dia na aba **Monitoração › Agentes, Chaves e SNMP › Avaliação de Segurança (SCA · CIS Nível 1)**. O agente espalha as execuções com uma variação aleatória de até 15 minutos para que várias máquinas não rodem ao mesmo tempo.

Custo medido no catálogo Linux completo (52 regras, usuário sem privilégio de root, servidor de teste): **1,03 a 1,33 segundos por execução**, média de **1,10 s**. No Windows o custo depende da inicialização do PowerShell (normalmente entre 1 e 3 segundos para 16 regras).

| Execuções por dia | Intervalo | CPU por máquina/dia | CPU por máquina/mês | Quando usar |
|---|---|---|---|---|
| 1 (padrão) | 24 h | ~1 a 2 s | ~30 s | Recomendado para a maioria das máquinas. |
| 2 | 12 h | ~2 a 4 s | ~1 min | Servidores expostos à internet. |
| 3 | 8 h | ~3 a 6 s | ~1,5 min | Ambientes com mudanças frequentes. |
| 4 | 6 h | ~4 a 8 s | ~2 min | Servidores críticos (domínio, banco, web). |

O custo no servidor também é pequeno. Cada execução processa um resultado por máquina, cerca de 52 a 68 linhas, em poucos milissegundos. A ingestão guarda as 30 execuções mais recentes por máquina para histórico.

O verificador é reexecutado em cada execução. Para reduzir ainda mais o custo em máquinas antigas, comece com 1 vez por dia e só aumente quando houver motivo (por exemplo, depois de uma troca de política ou de um incidente).

## Aprendizado de comportamento e falsos positivos

Alguns desvios são legítimos em uma máquina específica. Exemplos: uma conta administrativa corporativa, um binário SUID de uma ferramenta aprovada ou um serviço ouvindo em uma porta de aplicação. Para evitar alertas repetidos, o SCA oferece três mecanismos:

**1. Aprendizado automático (regras "Aprendíveis").** Só as regras marcadas como aprendíveis enviam os valores observados, como conta com privilégio de administrador, arquivos SUID/SGID fora da lista padrão, portas de escuta fora da lista e diretórios home com permissões abertas. Quando o mesmo valor aparece em execuções consecutivas (padrão: 3, configurável de 2 a 10), o servidor cria uma **exceção aprendida**. A partir da execução seguinte o item fica OK com a mensagem "Coberto por exceção". Se o valor deixar de aparecer (por exemplo, a conta foi removida), a exceção aprendida é marcada como **obsoleta** e o item volta a avaliar normalmente. Se o conjunto de valores mudar e algum valor novo aparecer sem cobertura, o item volta a WARN/CRIT.

**2. Exceções manuais.** O administrador ou operador com permissão de edição cria uma exceção para um valor específico, com justificativa, no painel da máquina. A exceção fica registrada na auditoria.

**3. Reconhecer falha avaliada.** Ao reconhecer, o item fica OK e o nome de quem reconheceu e o horário aparecem no detalhe. Se o valor mudar (por exemplo, outra opção do sshd), um **novo alerta** é gerado. Isso evita que um "aceito" antigo esconda uma mudança nova.

As regras que representam risco direto (senha vazia, UID 0 duplicado, SMBv1, UAC, login SSH root com senha, senhas vazias no SSH) **não** são aprendíveis, e o item só fica OK com um reconhecimento ou exceção explícitos do administrador.

## Alertas, notificações e chamados

Cada item SCA é um item monitorado comum. Por isso, tudo o que já funciona para CPU, disco e serviços funciona também para o SCA:

* o host muda de estado quando um item SCA muda para WARN ou CRIT (opção "Falhas elevam o estado da máquina", ligada por padrão);
* regras de notificação por host ou item monitorado (por cliente, host, tag ou expressão regular) podem notificar os canais Telegram e e-mail;
* regras com "Pode abrir/fechar chamados" abrem o chamado na transição para WARN/CRIT e o fecham quando o item volta a OK;
* cada transição para falha grava um evento em **Segurança** (Detalhes da Máquina), com regra, severidade e item CIS. Eventos com o mesmo detalhe não são duplicados enquanto o item continuar em falha.

## Onde ver os resultados

| Tela | Conteúdo |
|---|---|
| Monitoração › Detalhes da Máquina › *Resultados da coleta SCA desta máquina · Avaliação de Segurança (CIS Nível 1)* (menu recolhível, 3º item da aba: **Cliente** → **Selecione a máquina** → **Resultados da coleta SCA** → restante; resumo na legenda; as caixas de alerta SCA que antes apareciam soltas no painel ficam no submenu *Mensagens de alerta da coleta SCA*) | Resumo (pontuação, geral, OK/falhas, críticas e alertas, última coleta), pontuação, estado geral, contagem OK/falhas e duração (a data da execução fica na linha do perfil, em hora do servidor); tabela de falhas com detalhe, valores observados e severidade; botões Reconhecer e Criar exceção manual; itens não avaliados; itens em conformidade; comportamento observado. |
| Monitoração › Agentes, Chaves e SNMP › *Avaliação de Segurança (SCA · CIS Nível 1)* | Ativar/desativar, frequência (1 a 4 por dia, com custo estimado), aprendizado, execuções consecutivas, retenção da observação, sistemas avaliados, elevação do estado da máquina, notificação, pontuação por máquina, exceções e ajustes de regras por máquina. |
| Visão Geral de Clientes e Dashboards Personalizados | Os itens SCA entram nas estatísticas de itens por estado como qualquer outro item. |
| Itens monitorados da máquina | Cada regra aparece como `SCA: <título>` com o estado atual. |
| CLI no agente | `synapse-agent sca results`, `synapse-agent sca rules`, `synapse-agent sca run [--save]` e `synapse-agent checks results` (o SCA aparece como tipo `SCA`). |

## Visão no agente (sem servidor)

O agente 1.3.0 também permite consultar o último resultado localmente:

```bash
sudo synapse-agent sca results --config /etc/synapse-agent/config.json
sudo synapse-agent sca rules   --config /etc/synapse-agent/config.json   # regras aplicadas e ajustes
sudo synapse-agent sca run     --config /etc/synapse-agent/config.json   # executa agora (não altera nada)
sudo synapse-agent checks results --config /etc/synapse-agent/config.json  # todos os checks, incluindo SCA
```

Use `--save` em `sca run` para gravar o resultado localmente e enviá-lo na próxima telemetria.

No Windows, use `SynapseAgent.exe sca results --config "C:\ProgramData\SynapseAgent\config.json"`.

## Dependências por sistema operacional

Os verificadores são embutidos no binário do agente (`go:embed`). Nenhum arquivo precisa ser copiado à parte, e o servidor não envia scripts ao SCA. Cada verificador usa apenas ferramentas que já vêm no sistema operacional:

| Sistema | Ferramentas usadas | Observações |
|---|---|---|
| Debian, Ubuntu, Mint | `sh` (dash), `awk` (mawk), `grep`, `sed`, `find`, `stat`, `tr`, `cut`, `sort`, `printf` (coreutils) | Vem tudo no sistema base. |
| RHEL, Rocky, AlmaLinux, Fedora, Oracle Linux | `sh` (bash), `gawk`, coreutils | Vem tudo no sistema base. |
| SUSE, openSUSE | `sh`, `gawk`, coreutils | Vem tudo no sistema base. |
| Arch, Manjaro | `sh`, `gawk`, coreutils | Vem tudo no sistema base. |
| Alpine e derivados | `sh` (BusyBox), `awk`, `grep`, `find`, `stat` (BusyBox) | O verificador foi escrito em POSIX sh e testado com dash e mawk. Em BusyBox, regras que dependem de `stat` retornam UNKNOWN se a versão não suportar a opção, e não geram falso positivo. |
| Windows 10, 11 e Server 2016 ou superior | PowerShell 5.1 (nativo), `net accounts`, `Get-NetFirewallProfile`, `Get-MpComputerStatus`, `Get-BitLockerVolume`, Registro | Se um cmdlet não existir (edições antigas ou Defender removido por política), a regra usa o Registro ou retorna UNKNOWN. |
| Serviços | `systemctl` (systemd) ou `rc-service` (OpenRC) | Usado para auditd, NTP e serviços desativados. |

No Linux e no BSD o serviço do agente (`SynapseAgent.service`, instalado pelo instalador) roda como root, e no Windows o serviço roda como LocalSystem. Nessas condições o SCA tem leitura completa dos arquivos de configuração, incluindo `/etc/shadow`. Quando o verificador é executado manualmente por um usuário comum (`synapse-agent sca run`), as regras que dependem desses arquivos retornam UNKNOWN com o motivo "permissão negada", sem gerar falso positivo.

## Segurança do próprio SCA

* **Somente leitura**: o verificador lê arquivos e consulta ferramentas; não altera arquivos, serviços ou Registro.
* **Sem shell arbitrário**: só executa o verificador embutido, com argumentos que vêm do catálogo validado no servidor (regex de ID, tipos de regra conhecidos, caminhos absolutos limitados).
* **Validação no servidor**: perfil, IDs, estados, detalhes (até 300 caracteres, sem caracteres de controle) e observações (até 160 caracteres, no máximo 100 por regra) são sanitizados antes de qualquer gravação.
* **Limites de recurso**: 150 s de execução, 1 MiB de saída, `find` com profundidade limitada (6 níveis para SUID/SGID, 4 para arquivos graváveis por todos).
* **Registro de auditoria**: ativação, mudança de frequência, ajustes de regra, exceções e reconhecimentos são registrados na auditoria do sistema.

## Remediação

Cada regra traz uma remediação curta, exibida no alerta e no detalhe do item, por exemplo "Configure PermitRootLogin no|prohibit-password em /etc/ssh/sshd_config e reinicie o sshd". A remediação não é aplicada automaticamente. Depois de corrigida, a próxima execução marca o item como OK, e o chamado vinculado é fechado se a regra de abertura/fechamento estiver configurada.

## Procedimento recomendado de implantação

1. Atualize os agentes para a versão 1.3.0 ou superior (o SCA não aparece para agentes antigos).
2. Abra **Monitoração › Agentes, Chaves e SNMP › Avaliação de Segurança (SCA · CIS Nível 1)** e marque "Ativar a avaliação SCA nos agentes".
3. Deixe 1 execução por dia e o aprendizado ligado no primeiro mês.
4. Aguarde a primeira execução (até 24 h, ou use `synapse-agent sca run --save` para antecipar).
5. Revise as falhas no menu **Resultados da coleta SCA desta máquina** (aba Detalhes da Máquina, logo abaixo de Selecione a máquina), corrija o que for real e reconheça ou crie exceções para o que for legítimo.
6. Depois de 3 a 4 execuções, as exceções aprendidas reduzem os alertas repetitivos.
7. Configure a regra de notificação/chamados (por cliente ou tag) quando o ruído já estiver controlado.

## Limites conhecidos

* O catálogo cobre o CIS Nível 1 mais comum a servidores e estações. Não cobre todos os itens dos benchmarks CIS completos (Nível 2, controles específicos de SQL Server, Exchange, browser etc.).
* O SCA não faz correção automática.
* Configurações com `Include` ou blocos `Match` no sshd que não possam ser resolvidos retornam UNKNOWN.
* Em ambientes muito antigos (sem `stat` completo), algumas regras ficam UNKNOWN.
* Resultados SCA não interferem no estado de hosts SNMP (o coletor SNMP não executa SCA).

## Diagnóstico rápido

| Sintoma | Causa provável | Solução |
|---|---|---|
| Nenhum item `SCA: …` aparece | SCA desativado, SO sem perfil (FreeBSD, macOS) ou agente anterior a 1.3.0 | Ativar no painel, atualizar o agente. |
| Alerta "Sem resultado SCA há mais de 36 h" | O agente envia telemetria, mas não envia SCA (agente antigo, SCA recém-ativado ou falha no verificador) | Atualizar o agente, conferir `synapse-agent sca run` na máquina. |
| Itens UNKNOWN "permissão negada" | O agente não lê `/etc/shadow` ou o `pwquality` | Ver a seção de dependências; executar com privilégio de leitura. |
| Falha volta sempre | Valor legítimo sem exceção | Usar "Criar exceção manual" ou aguardar o aprendizado. |
| Política não aplicada | O agente ainda não recebeu a nova telemetria | Aguardar o próximo ciclo (`synapse-agent status` mostra o estado). |

### Linux (Debian/Ubuntu, RHEL/Rocky/AlmaLinux, SUSE, Arch, Alpine e derivados) — 52 regras

Benchmark de referência: CIS Distribution Independent Linux / CIS Ubuntu Linux — Server Level 1 (Nível 1).

| ID | Item CIS | Verificação | Em falha | Aprendível |
|---|---|---|---|---|
| `LNX-1.4.1` | 1.4.1 | Permissões do grub.cfg (0400 root) | WARN | — |
| `LNX-1.5.1` | 1.5.1 | Kernel: ASLR ativo (kernel.randomize_va_space=2) | WARN | — |
| `LNX-1.5.2` | 1.5.2 | Kernel: dmesg restrito a root | WARN | — |
| `LNX-1.5.3` | 1.5.3 | Kernel: Endereços do kernel ocultos (kptr_restrict) | WARN | — |
| `LNX-1.5.4` | 1.5.4 | Kernel: Core dumps de SUID desabilitados (suid_dumpable=0) | WARN | — |
| `LNX-1.5.5` | 1.5.5 | Kernel: ptrace restrito (yama.ptrace_scope 1-3) | WARN | — |
| `LNX-1.6.1` | 1.6.1 | Controle de acesso obrigatório ativo (SELinux enforcing ou AppArmor) | WARN | — |
| `LNX-1.7.1` | 1.7.1 | Permissões de /etc/motd (0644 root) | WARN | — |
| `LNX-1.7.2` | 1.7.2 | Permissões de /etc/issue (0644 root) | WARN | — |
| `LNX-1.7.3` | 1.7.3 | Permissões de /etc/issue.net (0644 root) | WARN | — |
| `LNX-2.1.1` | 2.1.1 | Serviços de acesso remoto inseguros ausentes | WARN | — |
| `LNX-2.1.3` | 2.1.3 | Relógio sincronizado (NTP) | WARN | — |
| `LNX-2.1.22` | 2.1.22 | Somente portas de escuta previstas | WARN | sim |
| `LNX-3.1.1` | 3.1.1 | Kernel: Redirecionamentos ICMP rejeitados (IPv4/IPv6) | WARN | — |
| `LNX-3.2.1` | 3.2.1 | Kernel: Roteamento de origem rejeitado (IPv4/IPv6) | WARN | — |
| `LNX-3.2.2` | 3.2.2 | Kernel: Redirecionamentos ICMP não enviados | WARN | — |
| `LNX-3.2.7` | 3.2.7 | Kernel: Reverse path filtering ativo (rp_filter) | WARN | — |
| `LNX-3.2.8` | 3.2.8 | Kernel: Proteção SYN flood (tcp_syncookies) | WARN | — |
| `LNX-3.3.4` | 3.3.4 | Kernel: Pacotes suspeitos registrados (log_martians) | WARN | — |
| `LNX-3.3.5` | 3.3.5 | Kernel: ICMP broadcast ignorado | WARN | — |
| `LNX-3.3.6` | 3.3.6 | Kernel: ICMP inválido ignorado | WARN | — |
| `LNX-4.1.1.1` | 4.1.1 | auditd instalado e ativo | WARN | — |
| `LNX-4.2.1.3` | 4.2.1 | Journal do systemd persistente | WARN | — |
| `LNX-5.1.1` | 5.1.1 | SSH: autenticação por senha desativada | WARN | — |
| `LNX-5.1.6` | 5.1.6 | SSH: login direto de root restrito | CRIT | — |
| `LNX-5.1.7` | 5.1.7 | SSH: senhas vazias proibidas | CRIT | — |
| `LNX-5.1.8` | 5.1.8 | SSH: X11Forwarding desativado | WARN | — |
| `LNX-5.1.9` | 5.1.9 | SSH: MaxAuthTries <= 4 | WARN | — |
| `LNX-5.1.10` | 5.1.10 | SSH: IgnoreRhosts habilitado | WARN | — |
| `LNX-5.1.11` | 5.1.11 | SSH: HostbasedAuthentication desativado | WARN | — |
| `LNX-5.1.12` | 5.1.12 | SSH: PermitUserEnvironment desativado | WARN | — |
| `LNX-5.1.13` | 5.1.13 | SSH: LogLevel INFO ou VERBOSE | WARN | — |
| `LNX-5.1.14` | 5.1.14 | SSH: ClientAliveInterval entre 1 e 300 | WARN | — |
| `LNX-5.4.1.1` | 5.4.1 | Qualidade de senha (pwquality) conforme CIS | WARN | — |
| `LNX-5.4.1.2` | 5.4.1 | Bloqueio de conta após tentativas inválidas | WARN | — |
| `LNX-5.4.1.4` | 5.4.1 | Reutilização de senha limitada | WARN | — |
| `LNX-5.4.2` | 5.4.2 | Contas de sistema sem shell de login | WARN | — |
| `LNX-5.4.3.1` | 5.4.3 | Somente root com UID 0 | CRIT | — |
| `LNX-5.4.3.2` | 5.4.3 | Sem UID duplicados entre usuários | WARN | — |
| `LNX-5.4.4` | 5.4.4 | Nenhuma conta com senha vazia | CRIT | — |
| `LNX-5.5.1.1` | 5.5.1 | Política de expiração de senha (login.defs) | WARN | — |
| `LNX-5.5.1.4` | 5.5.1 | UMASK padrão 027 ou mais restritivo | WARN | — |
| `LNX-6.1.1` | 6.1.1 | Permissões de /etc/passwd e /etc/group (0644 root) | WARN | — |
| `LNX-6.1.2` | 6.1.2 | Nenhum arquivo gravável por todos em /etc sem sticky | WARN | — |
| `LNX-6.1.3` | 6.1.3 | Permissões de /etc/shadow e /etc/gshadow (0000 ou 0640) | WARN | — |
| `LNX-6.1.4` | 6.1.4 | Permissões dos arquivos de backup de passwd/group/shadow | WARN | — |
| `LNX-6.1.7` | 6.1.7 | Permissões de /etc/crontab (0600 root) | WARN | — |
| `LNX-6.1.8` | 6.1.8 | Permissões de /etc/cron.d e spool de cron (sem escrita para grupo/outros) | WARN | — |
| `LNX-6.1.8b` | 6.1.8 | Permissões de /etc/cron.hourly/daily/weekly/monthly (sem escrita para grupo/outros) | WARN | — |
| `LNX-6.1.9` | 6.1.9 | Arquivos com SUID fora da lista padrão | WARN | sim |
| `LNX-6.1.10` | 6.1.10 | Arquivos com SGID fora da lista padrão | WARN | sim |
| `LNX-6.2.7` | 6.2.7 | Diretórios home dos usuários restritos ao dono | WARN | sim |

### Windows 10, Windows 11 e Windows Server 2016 ou superior — 16 regras

Benchmark de referência: CIS Microsoft Windows Server / Windows 10 Enterprise Benchmark — Level 1 (Nível 1).

| ID | Item CIS | Verificação | Em falha | Aprendível |
|---|---|---|---|---|
| `WIN-1.1.1` | 1.1.1 | Comprimento mínimo de senha de 14 caracteres | WARN | — |
| `WIN-1.1.26` | 1.1.26 | Mensagem de aviso legal antes do logon | WARN | — |
| `WIN-1.2.1` | 1.2 | Bloqueio de conta (limite, duração e janela) | WARN | — |
| `WIN-2.3.0` | 2.3 | Sem contas locais extras com privilégio de administrador | WARN | sim |
| `WIN-2.3.1` | 2.3.1 | Conta Guest desabilitada | WARN | — |
| `WIN-2.3.2.1` | 2.3.2.1 | Sessões anônimas e SAM restritas | WARN | — |
| `WIN-2.3.2.5` | 2.3.2.5 | LLMNR desativado | WARN | — |
| `WIN-2.3.10` | 2.3.10 | Área de Trabalho Remota desativada quando não necessária | WARN | — |
| `WIN-2.3.10.7` | 2.3.10.7 | RDP exige NLA (quando o RDP está habilitado) | WARN | — |
| `WIN-2.3.11` | 2.3.11 | SMBv1 desativado | CRIT | — |
| `WIN-2.3.17` | 2.3.17 | Controle de Conta de Usuário (UAC) ativo com consentimento seguro | CRIT | — |
| `WIN-5.19` | 5.19 | Serviços inseguros desativados (Telnet, Registro Remoto) | WARN | — |
| `WIN-9.1.1` | 9.1 | Firewall dos perfis Domínio, Particular e Público ativo | WARN | — |
| `WIN-18.10.1` | 18.10.1 | Defender ativo com assinaturas com até 7 dias | WARN | — |
| `WIN-18.10.20` | 18.10.20 | BitLocker ativo na unidade do sistema (C:) | WARN | — |
| `WIN-18.10.42.1` | 18.10.42 | Microsoft Defender: proteção em tempo real, comportamento e scripts | CRIT | — |


## Regras aprendíveis

| SO | Regras aprendíveis |
|---|---|
| Linux | `LNX-2.1.22` (portas de escuta), `LNX-6.1.9` (SUID), `LNX-6.1.10` (SGID), `LNX-6.2.7` (diretórios home) |
| Windows | `WIN-2.3.0` (contas locais administrador) |

Todas as demais regras representam risco direto e só ficam OK com reconhecimento ou exceção explícitos.
