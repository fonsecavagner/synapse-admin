# Avaliação de Segurança (SCA · CIS, SSG, STIG, HardeningKitty e vulnerabilidades)

Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project · Licenciado sob AGPL-3.0.

## O que é

O SCA (Security Configuration Assessment) do Synapse Admin mede a saúde de segurança das máquinas gerenciadas pelo agente. O agente SynapseAgent executa no próprio host, de forma **somente leitura**, os catálogos de verificação selecionados pelo administrador. Cada verificação vira um **item monitorado** no módulo de Monitoração, com estado OK, WARN, CRIT ou UNKNOWN, e participa de todas as funções que já existem para itens: painéis, histórico, regras de notificação, Telegram, e-mail e abertura e fechamento automático de chamados.

A partir da versão 1.4.1 o módulo cobre quatro frentes:

| Frente | O que faz |
|---|---|
| **Benchmarks CIS** | CIS Benchmark Nível 1 por sistema operacional (catálogo próprio do Synapse: 52 regras Linux e 16 regras Windows). |
| **Catálogos públicos SSG/STIG/HardeningKitty** | Conversões reproduzíveis do SCAP Security Guide (ComplianceAsCode), dos DISA STIG e do HardeningKitty (Microsoft Security Baselines e STIG Windows), já no formato do agente, prontos para ativar. |
| **Catálogo versionado e assinado** | Cada perfil tem versões, changelog, histórico, rollback e importação/exportação de bundles assinados. Regras CIS suportadas atualizam-se automaticamente a partir de fontes upstream permitidas. |
| **Vulnerabilidades conhecidas (CVE)** | O agente envia inventário de pacotes; o servidor consulta OSV e enriquece CVEs com o feed CISA KEV de vulnerabilidades exploradas conhecidas. |

O SCA **não corrige** nada. Ele identifica o desvio em relação ao benchmark, mostra a remediação recomendada e avisa o responsável. Correções continuam sendo uma decisão e uma ação do administrador.

## Vantagens

| Vantagem | Como funciona no Synapse Admin |
|---|---|
| Detecção de configurações inseguras | CIS Nível 1, CIS Nível 2 (SSG), DISA STIG, MS Security Baseline e STIG Windows: SSH, kernel, senhas, permissões, SUID/SGID, auditd, firewall, Defender, SMBv1, RDP, BitLocker, UAC, BitLocker, LAPS e centenas de políticas de registro. |
| Perfil por tipo de máquina | O mesmo servidor envia o perfil de **Servidor** às máquinas cadastradas como Servidor/NAS e o de **Desktop/Notebook** às estações. Firewall, roteador e outros tipos recebem apenas os perfis aplicáveis. |
| Uma só tela | O resultado aparece como itens `SCA [perfil]: …` na máquina, nos painéis, nos relatórios e na Visão Geral de Clientes. |
| Vulnerabilidades sem instalar nada | Lista de pacotes (`dpkg`, `rpm`, `apk`) comparada com a OSV no servidor; a máquina não baixa base de CVE. |
| Conformidade CIS Controls v8 | Relatório por subcontrole (1.1 a 18.x), agregado por cliente e exportável em CSV. |
| Governança dos catálogos | Versões com changelog (novas/removidas/alteradas), aprovação do administrador, rollback e bundle assinado. |
| Chamados automáticos | Falhas (SCA e CVE) podem abrir chamado para o cliente (regras de "Pode abrir/fechar chamados") e fechar quando voltam a OK. |
| Menos falsos positivos | Aprendizado de comportamento, exceções por valor observado e reconhecimento de falha avaliada. |
| Custo mínimo | Padrão de 1 execução por dia, cerca de 1 segundo de CPU por execução no CIS Nível 1; política só é reenviada ao agente quando muda. |
| Zero dependências extras | Os verificadores são scripts embutidos no binário do agente e usam apenas ferramentas padrão de cada sistema operacional. |
| Segurança do próprio SCA | Somente leitura, sem shell arbitrário, política assinada e cifrada pelo mesmo canal da telemetria, saída limitada e sanitizada no servidor. |
| Multi-cliente | Pontuação, exceções e relatórios por máquina e por cliente, restritos pelo escopo de clientes do usuário. |

## Perfis de verificação e categorias de máquina

Cada **perfil** é um catálogo de regras com sistema operacional, família (CIS, SSG, STIG, HardeningKitty, Microsoft Baseline), benchmark de origem, versão e descrição. Os perfis que acompanham o pacote ficam em `sca/*.json` e são registrados no banco na primeira inicialização (e a cada novo pacote).

| Sistema | Perfil | Família | Regras | Uso típico |
|---|---|---|---:|---|
| Linux | `linux-cis-l1` | CIS Benchmark | 52 | Padrão de qualquer Linux (servidor, desktop, notebook). |
| Windows | `windows-cis-l1` | CIS Benchmark | 16 | Padrão de qualquer Windows 10/11/Server. |
| Ubuntu 22.04 | `ssg-ubuntu2204-cis-l1` / `-cis-l2` / `-stig` | SSG CIS / DISA STIG | 42 / 46 / 21 | Servidores Ubuntu (Nível 2 e STIG para expostos). |
| Ubuntu 24.04 | `ssg-ubuntu2404-cis-l1` / `-cis-l2` / `-stig` | SSG CIS / DISA STIG | 42 / 46 / 21 | Servidores e estações Ubuntu 24.04. |
| RHEL/Rocky/Alma 9 | `ssg-rhel9-cis-l1` / `-cis-l2` / `-stig` | SSG CIS / DISA STIG | 31 / 33 / 47 | Servidores Red Hat e derivados 9. |
| Debian 12 | `ssg-debian12-cis-l1` / `-cis-l2` | SSG CIS | 42 / 46 | Servidores Debian 12. |
| Windows 10/11/Server | `hardeningkitty-disa-stig` / `hardeningkitty-ms-baseline` | DISA STIG / Microsoft Baseline | 13 / 11 | Estações e servidores com políticas corporativas. |

Também há os perfis opcionais `cis-apache-httpd24-l1` (Apache HTTP Server 2.4 v2.4.1, regras CIS 5.8 e 8.1) e `cis-nginx-l1` (uma regra, CIS NGINX 3.0.0 L1 Loadbalancer, 2.5.1). Eles só se aplicam a Linux da categoria Servidor quando selecionados pelo administrador. O CIS lista Apache 2.4 v2.4.1 e NGINX v3.1.0 como versões recentes; o perfil NGINX disponível é explicitamente da versão anterior v3.0.0, pois a atualização 3.1.0 requer revisão das mudanças no procedimento de auditoria. **Não considerar esse subconjunto evidência de conformidade integral nem atualidade do Benchmark NGINX 3.1.0.** Fontes: [CIS Apache HTTP Server](https://www.cisecurity.org/benchmark/apache_http_server), [auditoria pública Apache 2.4 v2.4.1 L1](https://www.tenable.com/audits/CIS_Apache_HTTP_Server_2.4_v2.4.1_L1), [CIS NGINX](https://www.cisecurity.org/benchmark/nginx), [auditoria pública NGINX v3.0.0 L1](https://www.tenable.com/audits/CIS_NGINX_v3.0.0_L1_Loadbalancer) e [nota CIS sobre atualização de NGINX v3.1.0](https://www.cisecurity.org/insights/blog/cis-benchmarks-november-2026-update).

O administrador também solicitou cobertura para **BIND, Docker, Kubernetes, MariaDB, PostgreSQL, Oracle MySQL e Oracle Database**. O catálogo oficial CIS consultado lista, entre outras versões por produto/edição: BIND 9.11 (1.0.0) e 9.9 (3.0.1); Docker 1.9.1; Kubernetes 2.1.0; MariaDB Enterprise Server 11.8 (1.0.0), 10.11 (1.0.1) e 10.6 (1.1.1); PostgreSQL 18 (1.0.1); Oracle MySQL Community e Enterprise 9.7 (1.0.0); Oracle Database 26ai (1.0.0), além de versões anteriores. **Essas entradas confirmam que existem benchmarks, não que as regras estejam implementadas no Synapse.** As recomendações detalhadas e procedimentos de auditoria não estavam disponíveis nas páginas CIS públicas consultadas sem preencher formulário/login; portanto, esses sete produtos ainda não têm perfis CIS no pacote. A implementação deve aguardar acesso legítimo às edições exatas, revisão de critérios e testes read-only por versão. Fontes oficiais: [BIND](https://www.cisecurity.org/benchmark/bind), [Docker](https://www.cisecurity.org/benchmark/docker), [Kubernetes](https://www.cisecurity.org/benchmark/kubernetes), [MariaDB](https://www.cisecurity.org/benchmark/mariadb), [PostgreSQL](https://www.cisecurity.org/benchmark/postgresql), [Oracle MySQL](https://www.cisecurity.org/benchmark/oracle_mysql) e [Oracle Database](https://www.cisecurity.org/benchmark/oracle_database).

O kind `web_config` apenas lê arquivos `.conf` sob `/etc/apache2`, `/etc/httpd` ou `/etc/nginx`; não chama `apachectl`, `nginx -T`, não acessa rede e não altera serviço. A coleta só é considerada aplicável quando encontra executável do software em caminhos conhecidos ou no PATH; um diretório/arquivo de configuração residual sem executável é tratado como fora de escopo (`UNKNOWN`), não como falha. Software detectado sem configuração ou diretiva observável também resulta em `UNKNOWN`. Como o coletor não resolve completamente o grafo de `Include`, precedência de todos os blocos/VirtualHosts, caminhos compilados alternativos, containers ou configuração fornecida por argumentos, o resultado é um subconjunto informativo. Reveja os critérios e a configuração efetiva com o benchmark aplicável antes de remediar.

O detalhe da máquina também apresenta **Inventário de aplicativos instalados (Windows/macOS)** em seção recolhida. Windows: consulta somente leitura às chaves de desinstalação do Registro (escopos de 32 e 64 bits); macOS: metadados de aplicativos `.app`. A lista é limitada e deduplicada no agente, e corresponde ao snapshot mais recente recebido (não a histórico de instalações). Nome/versão podem faltar ou ser fornecidos incorretamente pelo fabricante; aplicativos portáteis, pacotes sem metadados registrados e formatos fora dessas fontes podem não aparecer. O inventário é informacional: não prova que o software esteja em execução, não é atualmente correlacionado com CVEs e não envia dados a SIEM/EDR externos.

O pacote contém 17 perfis embarcados (mais os perfis importados pelo administrador); o total de regras agora inclui 3 regras de serviço web e pode variar conforme os catálogos upstream.

Os catálogos SSG/STIG/HK foram gerados pelo conversor reproduzível `tools/build_sca_catalog.py` a partir dos repositórios oficiais (SCAP Security Guide `d03edcc` e HardeningKitty `da09760`, registrados em `source`). Para regenerar: `pip install pyyaml` e `python tools/build_sca_catalog.py` (o primeiro uso baixa os repositórios para `tools/upstream/`; `--reuse-upstream` reaproveita). O conversor inclui apenas critérios integralmente representáveis pelos tipos de verificação somente leitura do agente (`sshd_value`, `sysctl`, `file_perm`, `keyfile` e verificadores de Registro Windows); critérios com `oscap`/`bash` arbitrário, PAM complexo ou GPO não são convertidos. No Ubuntu 22.04 de teste, a execução completa dos perfis L1/L2/STIG levou entre 50 e 141 ms cada. SSH: `Include` é expandido em ordem; blocos `Match` não definem o valor global e vale a primeira diretiva encontrada fora desses blocos. Cobertura: sysctl, permissões exatas de arquivos críticos e pwquality; em alguns controles o modo exato é mais restritivo que o upstream (use as exceções). Como os benchmarks são genéricos, cada perfil do Linux vale para todas as distribuições que usam as mesmas ferramentas; a categoria escolhida evita que regras de servidor gerem ruído em desktops e vice-versa.

Em **Monitoração → Administração → Agentes, chaves e SNMP → Segurança (SCA) → Perfis de verificação**, o administrador:

1. Liga cada perfil e escolhe as **categorias de máquina** em que ele vale (Servidor, Desktop, Notebook, Firewall, Roteador, NAS/Storage, Máquina virtual, Outro). Vazio = categorias declaradas no catálogo.
2. Vê o custo estimado (regras × execuções por dia) antes de salvar.
3. Pode voltar ao padrão histórico (**CIS Nível 1 por sistema operacional**) com um clique.

Sem nenhum perfil selecionado, o comportamento é o histórico: o perfil CIS Nível 1 do sistema operacional, e os itens continuam com o nome antigo `SCA: <título>`. Com seleção explícita, os itens passam a ser `SCA [CIS L1 Linux]: <título>`, `SCA [STIG Ubuntu 22.04]: <título>` etc., o que evita colisão entre catálogos.

O servidor calcula, para cada máquina, a lista de perfis aplicáveis (SO do agente + categoria da máquina), aplica os ajustes e exceções e envia **somente os perfis selecionados**. A política tem um hash; se o hash não mudou e o agente 1.4.1 confirma suporte a delta, o servidor responde `unchanged` e não reenvia as regras, economizando banda e CPU.

## Catálogo versionado, atualização automática e changelog

Cada perfil tem versões numeradas em `app.sca_catalog_profiles`:

| Situação | O que acontece |
|---|---|
| Perfil sem versão ativa | A primeira versão entra como **ativa**. |
| Nova versão idêntica à ativa (mesmo SHA-256 das regras) | Nada é criado (`unchanged`). |
| Atualização CIS validada do upstream permitido | É ativada automaticamente, registrada com changelog e versão anterior preservada para rollback. |
| Bundle externo/importado | Segue a configuração de aprovação do bundle; por padrão permanece pendente. |
| Catálogo novo embarcado em pacote | Segue a opção existente de aprovação automática de catálogo do pacote. |
| Aprovar | A versão pendente vira ativa e a anterior fica `superseded`. |
| Rejeitar | A versão fica `rejected`; não é possível rejeitar a única versão ativa. |
| Restaurar | Qualquer versão do histórico volta a ser ativa (rollback). |

O **changelog** mostra a versão-base e a lista de regras novas, removidas e alteradas (com os campos que mudaram). Todos os eventos (ativação, pendência, aprovação, rejeição, rollback, importação, feed, consulta upstream) ficam em `app.sca_catalog_events` e na auditoria do sistema.

As opções (`Catálogos e atualizações › Atualizações automáticas`):

* **Ativar novas versões dos catálogos do pacote sem aprovação**: desligado por padrão; ligado, um novo pacote do Synapse atualiza os perfis diretamente.
* **Ativar automaticamente bundles assinados**: só bundles com a assinatura desta instalação (exportados por ela) entram direto; bundles de outras instalações ficam pendentes.
* **Atualizar e aplicar regras CIS oficiais automaticamente**: ligado por padrão; fontes fixas/allowlist (ComplianceAsCode/content e HardeningKitty), consulta mensal padrão. Um conversor local aceita somente critérios representáveis por verificações declarativas; não executa scripts nem conteúdo de código do upstream.

## Bundles assinados (exportar e importar)

O **bundle** é um arquivo JSON com todos os perfis ativos (ou os escolhidos), gerado em `Catálogos e atualizações › Exportar bundle`:

```json
{
  "format": "synapse-sca-catalog-bundle",
  "format_version": 1,
  "created_at": "2026-12-24T00:00:00Z",
  "created_by": "admin",
  "profiles": [ { "profile": "...", "os": "...", "categories": ["server"], "rules": [ ... ] } ],
  "sha256": "<SHA-256 canônico das regras>",
  "signature": "hmac-sha256:<HMAC da instalação>"
}
```

A chave HMAC é gerada por instalação e guardada cifrada em `integration_settings.sca_catalog_signing_key` (Fernet). A importação confere o formato, o SHA-256, a assinatura e **cada regra** (`sca_catalog.validate_profile_doc`): ID, tipo conhecido para o sistema, severidade, estado em falha, argumentos e subcontroles. Nenhum código é importado; o bundle só contém dados declarativos.

## Atualizações automáticas dos dados de segurança

O servidor consulta atualizações **uma vez por mês** (padrão), no ciclo de manutenção do processo de API de agentes (a cada 30 minutos ele verifica se já venceu o prazo):

1. **Regras CIS upstream**: mensalmente (configurável de diária a mensal), o servidor consulta commits dos repositórios allowlist, obtém os dados de benchmark e executa apenas o conversor local. A saída deve passar por validação estrita do catálogo Synapse; cada perfil novo é ativado automaticamente e versionado. Regras que não podem ser representadas com segurança são descartadas. A versão anterior continua disponível para rollback.
2. **Feed HTTPS de bundles** (opcional): até 5 URLs HTTPS públicas, limite de 4 MB e validação de bundle/assinatura. Continuam sujeitos às regras de aprovação configuradas.
3. **OSV**: busca CVEs para pacote/versão com cache de 12 horas. Um inventário repetido é reavaliado após esse prazo para capturar dados recém-publicados; cada heartbeat não dispara consultas externas.
4. **CISA KEV**: o snapshot oficial é atualizado diariamente. O feed é baixado e validado (JSON, tamanho, quantidade e IDs); atualização é atômica. Se houver falha, o último snapshot válido é mantido e o erro/data aparecem na aba de vulnerabilidades.

O botão **Verificar agora** tenta atualizar os feeds configurados, regras CIS e KEV imediatamente. O servidor registra versões e eventos; a tela exibe estado/horário da fonte. As novas regras chegam aos agentes na próxima atualização normal de política/telemetria. Não existe resposta automática no endpoint.

## Como uma verificação é executada

1. O servidor escolhe os perfis ativos aplicáveis ao sistema operacional do agente e à categoria da máquina, remove regras desativadas e aplica trocas de estado em falha para aquela máquina.
2. Se a política não mudou desde a última telemetria, o servidor responde `unchanged` (agente 1.4.1) e o agente mantém a política atual.
3. O agente grava o perfil em um diretório de trabalho privado, executa o verificador embutido (`sh` ou `powershell.exe -ExecutionPolicy Bypass -NoProfile`) com um limite de 150 segundos e limite de 1 MiB de saída.
4. Cada regra devolve PASS, FAIL ou UNKNOWN com um detalhe curto. Os valores observados (por exemplo, `22/tcp 0.0.0.0 (sshd)`) são enviados para itens aprendíveis.
5. O resultado volta na telemetria seguinte, com duração, pontuação, lista de perfis executados e o hash da política aplicada.
6. No servidor, cada regra vira o item `SCA [perfil]: <título>` (ou `SCA: <título>` no modo legado):

| Resultado da regra | Estado do item | Observação |
|---|---|---|
| PASS | OK | O item fica verde no painel. |
| FAIL em regra `CRIT` | CRIT | Ex.: root com login SSH direto, conta com senha vazia, SMBv1 ativo. |
| FAIL em regra `WARN` | WARN | Ajustável para CRIT por máquina. |
| UNKNOWN | UNKNOWN | Não é tratado como falha: falta permissão, ferramenta ausente ou valor não resolvido. |
| Coberto por exceção | OK | Detalhe informa que existe uma exceção. |
| Falha reconhecida | OK | Permanece OK enquanto o detalhe não mudar. |

A pontuação da máquina é `100 × OK / (OK + falhas)`. Itens UNKNOWN não entram no cálculo. Se dois perfis têm regras com o mesmo ID, vale a primeira ocorrência (evita contagem dupla).

## Frequência e custo de processamento

O padrão é **1 execução por dia**. O administrador pode escolher **1, 2, 3, 4 ou 6 execuções por dia** na aba **Geral**. As execuções são espaçadas igualmente ao longo de 24 horas: respectivamente, a cada 24, 12, 8, 6 ou 4 horas. Não há variação aleatória entre as execuções recorrentes.

Custo medido no catálogo Linux do CIS Nível 1 (52 regras, usuário sem privilégio de root, servidor de teste): **1,03 a 1,33 segundos por execução**, média de **1,10 s**. No Windows o custo depende da inicialização do PowerShell (normalmente entre 1 e 3 segundos para 16 regras). Os catálogos SSG/STIG/HK têm mais regras; a aba **Perfis de verificação** estima o custo combinado (~21 ms por regra Linux, ~60 ms por regra Windows) antes de salvar.

| Execuções por dia | Intervalo | CPU por máquina/dia (CIS N1) | CPU por máquina/mês | Quando usar |
|---|---|---|---|---|
| 1 (padrão) | 24 h | ~1 a 2 s | ~30 s | Recomendado para a maioria das máquinas. |
| 2 | 12 h | ~2 a 4 s | ~1 min | Servidores expostos à internet. |
| 3 | 8 h | ~3 a 6 s | ~1,5 min | Ambientes com mudanças frequentes. |
| 4 | 6 h | ~4 a 8 s | ~2 min | Servidores críticos (domínio, banco, web). |
| 6 | 4 h | ~6 a 12 s | ~3 min | Hosts críticos que precisam de verificações mais frequentes. |

### Janela horária

Na aba **Geral** o administrador pode definir o horário preferido da **primeira execução**, por exemplo **01:00 às 05:00**, para iniciar o ciclo fora do pico. A janela usa o **horário local de cada máquina** (fuso do próprio host), de hora em hora (00:00 a 23:00). O fim é exclusivo: 01:00 às 05:00 cobre de 01:00 a 04:59. Um fim menor que o início atravessa a meia-noite (ex.: 22:00 às 06:00); início igual ao fim desliga a janela. Depois da primeira execução, as seguintes seguem o intervalo regular de 24/N horas mesmo quando ficam fora dessa janela.

| Situação do agente (1.4.1+) | Comportamento |
|---|---|
| Intervalo vencido dentro da janela | Executa na hora. |
| Primeira execução fora da janela (ex.: política nova às 14:00) | Aguarda a próxima abertura da janela; nada se perde. |
| Execução recorrente fora da janela | Executa no horário previsto pelo intervalo uniforme; a janela não a atrasa. |

A janela pode atrasar somente a primeira coleta do ciclo; não altera o espaçamento posterior. Por exemplo, com **3 execuções por dia**, janela preferida de **01:00–06:00** e primeira coleta às **02:00**, as próximas ocorrem às **10:00** e **18:00**, ainda que estejam fora da janela. Alterar a janela não exige reenviar as regras: a política com hash `unchanged` já leva a janela. Agentes anteriores à 1.4.1 ignoram o campo e continuam sem essa preferência inicial. O log do agente registra `primeira coleta adiada para a janela preferida` quando isso acontece.

O limite de regras enviadas por máquina é 600 (cerca de 12 s no pior caso Linux). No servidor, cada execução processa um resultado por máquina em poucos milissegundos e guarda as 30 execuções mais recentes.

## Vulnerabilidades conhecidas (CVE)

A aba **Vulnerabilidades (CVE)** ativa um inventário complementar, com frequência configurável de **1, 2, 3, 4 ou 6 vezes por dia** e intervalos iguais (24/N horas); a janela preferida vale apenas para a primeira execução do inventário:

1. O agente lista os pacotes instalados, **somente leitura**: `dpkg-query` (Debian/Ubuntu), `rpm` (RHEL/Rocky/AlmaLinux/CentOS) ou `apk` (Alpine), incluindo o pacote de origem e a versão de origem (o que a distribuição realmente corrige). Máximo de 2.500 pacotes, saída limitada a 1 MiB.
2. O servidor valida cada nome/versão (regex), detecta a distribuição (`/etc/os-release`) e consulta a **OSV** em lotes de 500 (`querybatch`). Respostas ficam em cache (12 h); detalhes (CVSS, severidade e versão corrigida) por 24 h.
3. O servidor cruza IDs e aliases CVE com o catálogo CISA KEV. Uma CVE presente no KEV é marcada como **exploração conhecida**, recebe prioridade `CRIT` independentemente da severidade-base e aparece indicada na tabela. Isso altera apenas o estado e a triagem de checks; não executa correção nem ação remota.
4. Cada CVE vira o item `VULN [CVE-…] pacote` e participa de notificações/chamados como os demais checks. Se OSV falhar, achados anteriores são preservados; ausência de resposta externa nunca é tratada como inventário limpo.
4. O painel da máquina (`Detalhes da Máquina`) mostra um submenu **Vulnerabilidades conhecidas (CVE) desta máquina** com contagens por severidade e a tabela (CVE, pacote, versão, CVSS, corrigido em, detalhe e **Recomendação da solução**: "Atualizar o pacote X para a versão corrigida ou superior" ou, sem correção publicada, aplicar a mitigação do fornecedor e restringir exposição).

Limites: Linux (Ubuntu, Debian, RHEL, Rocky, AlmaLinux, CentOS 9, Alpine, Wolfi); Windows não é avaliado nesta versão. É um inventário **baseado em versão**: pacotes corrigidos com *backport* sem mudar a versão podem não ser identificados. Nada é instalado ou atualizado na máquina. A lista por host é limitada pela configuração (padrão 40, até 200).


### Recomendação da solução junto aos problemas

Na tabela **Itens fora dos perfis avaliados** (WARN/CRIT) a coluna **Recomendação da solução** traz, para cada regra, o comando ou ajuste de configuração cadastrado no catálogo (`remediation` da regra) seguido da referência do benchmark (ex.: `chmod 400 /boot/grub/grub.cfg && chown root:root /boot/grub/grub.cfg (CIS 1.4.1)`). A mesma coluna aparece em **Itens não avaliados** (com o ajuste da regra correspondente). O texto vem do perfil ativo no banco (`app.sca_catalog_profiles`) ou, na ausência, do perfil embutido, sem consulta por regra (um único carregamento em cache por renderização). Os itens em conformidade não exibem recomendação.

### Saúde do host e resultados SCA

Por padrão, itens SCA/CVE fora do perfil (WARN/CRIT) elevam o estado geral da máquina. Há dois níveis de controle:

1. **Global** — *Avaliação de Segurança (SCA)* › aba Geral › **Falhas elevam o estado da máquina**.
2. **Por host** — *Monitoração › Agentes, Chaves e SNMP* › escolher cliente e agente › **Habilitar ou desabilitar itens** › **Não considerar resultados SCA na saúde do host** › **Salvar política e regras de monitoramento** (somente administrador).

Com a caixa marcada a Avaliação de Segurança **continua** rodando e monitorando aquele host: os itens `SCA [...]`/`VULN` continuam na lista de itens monitorados (com threshold, reconhecimento e exceções), alertas, notificações e chamados automáticos continuam iguais; somente o **estado geral do host** (OK/WARN/CRIT) nos painéis, relatórios, visão geral de clientes e histórico passa a ignorar os resultados SCA/CVE (o estado volta a ser o dos itens operacionais: CPU, RAM, discos, rede, TCP, serviços, processos, plugins e API REST). Ao marcar, o estado atual do host é recalculado na hora a partir da última telemetria recebida (com evento no histórico); ao desmarcar, a nova regra vale a partir do próximo resultado SCA. Armazenamento: `app.sca_host_settings` (`exclude_overall`), auditoria `UPDATE_SCA_HOST_HEALTH_FLAG`.

## Conformidade CIS Controls v8

A aba **Conformidade (CIS Controls v8)** cruza a última coleta de cada máquina com os **18 controles** do CIS Controls v8. Cada regra declara seus subcontroles (`controls` no catálogo, ex.: `LNX-5.1.6 → 4.2, 5.4`); regras de catálogos importados sem essa informação usam uma referência aproximada por tema. O relatório mostra, por subcontrole, o número de máquinas, OK, alerta, crítico, não avaliado e o percentual de conformidade, com detalhamento por máquina × controle e exportação CSV. Filtra por cliente conforme o escopo do usuário.

O mapeamento é **aproximado** (um controle CIS é maior do que regras de configuração) e serve para priorizar: controles com baixa conformidade indicam onde a maioria dos desvios está concentrada.

## Alertas, notificações e chamados

Cada item SCA e cada CVE é um item monitorado comum. Por isso, tudo o que já funciona para CPU, disco e serviços funciona também para o SCA:

* o host muda de estado quando um item muda para WARN ou CRIT (opção "Falhas elevam o estado da máquina", ligada por padrão);
* regras de notificação por host ou item monitorado (por cliente, host, tag ou expressão regular) podem notificar os canais Telegram e e-mail;
* regras com "Pode abrir/fechar chamados" abrem o chamado na transição para WARN/CRIT e o fecham quando o item volta a OK;
* cada transição para falha grava um evento em **Segurança** (Detalhes da Máquina); o mesmo CVE não gera evento repetido enquanto continuar.

### Volume de notificações (agrupamento e reenvio)

O agente reenvia o último resultado do SCA e do inventário de CVE em **toda** telemetria (a cada 60 s), para que o servidor sempre tenha o estado atual mesmo após uma reconexão. O servidor trata isso de forma idempotente:

1. **Cada avaliação é processada uma única vez.** A execução é identificada por `evaluated_at` + `policy_hash` (SCA) ou `collected_at` (inventário). Reenvios apenas devolvem os itens já calculados: não gravam nova execução, não consultam a OSV de novo e não geram transição.
2. **Os itens `SCA …` e `VULN …` não são removidos pela telemetria comum.** A poda de serviços que sumiram do payload do agente ignora esses itens; eles só são removidos pelas próprias avaliações (regra desligada ou fora do perfil). Sem isso, cada ciclo via o item "sumir" e "voltar", disparando uma notificação por item a cada minuto.
3. **Notificação só em mudança de estado.** Só transições reais (OK → WARN/CRIT, WARN ↔ CRIT, WARN/CRIT → OK) notificam. Mudanças apenas no texto do resultado (contagens, listas reordenadas, versão corrigida) atualizam a tela sem gerar evento nem mensagem.
4. **Uma mensagem por item, com a regra daquele item.** O evento de segurança de um item SCA/CVE é entregue como a transição daquele item monitorado — nunca como uma mensagem extra "Evento #N" — e passa pelas mesmas regras: escopo por item, cliente, host, tag ou expressão regular, agrupamento **imediato**, **por quantidade**, **por janela de tempo** ou **quantidade + tempo**, supressão por janela de manutenção, cooldown e "Pode abrir/fechar chamados".

Para máquinas com muitos desvios, crie uma regra por item monitorado (ex.: escopo *item*, item `service|SCA …`) com agrupamento por janela (ex.: 10 minutos) para receber apenas a última mensagem de cada item quando o estado não mudar nesse período.

**Mensagens antigas enviadas em excesso.** Um bot do Telegram não consegue ler o histórico do chat; ele só apaga as **próprias** mensagens enviadas nas últimas 48 horas. Para limpar:

1. atualize o servidor e aguarde um ciclo de telemetria de cada agente;
2. em **Monitoração → Administração → Agentes, chaves e SNMP → Alertas e regras → Fila de notificações** (administrador), use **Limpar todas as notificações pendentes (apenas administrador)** para descartar o que ficou acumulado na fila agrupada; **Limpar notificações repetidas** mantém só a mais recente de cada tipo;
3. no Telegram, no desktop ou no Telegram Web, selecione as mensagens antigas do bot e use **Excluir** (disponível para as mensagens com menos de 48 h); ou desative temporariamente o bot, limpe e reative.

## Onde ver os resultados

| Tela | Conteúdo |
|---|---|
| Monitoração → Administração → Agentes, chaves e SNMP → Segurança (SCA) → **Geral** | Ativar/desativar, frequência (1, 2, 3, 4 ou 6 por dia, com custo estimado), **janela horária preferida para a primeira coleta** (ex.: 01:00 às 05:00), aprendizado, execuções consecutivas, retenção da observação, sistemas avaliados, elevação do estado da máquina, notificação, validade do resultado e pontuação por máquina. |
| › **Perfis de verificação** | Perfis ativos por SO, categorias de máquina por perfil, custo estimado, voltar ao padrão. |
| › **Catálogos e atualizações** | Pendentes (com changelog, Aprovar/Rejeitar), tabela de perfis e versões, histórico com rollback, importar/exportar bundle, feed e fontes oficiais mensais, eventos. |
| › **Conformidade (CIS Controls v8)** | Relatório por subcontrole, detalhe por máquina, CSV. |
| › **Vulnerabilidades (CVE)** | Ativar, frequência, limite de CVEs por máquina, resumo por máquina e detalhe. |
| › **Exceções e ajustes** | Exceções aprendidas e manuais (reativar, desativar, obsoleta, remover) e ajustes de regras por máquina (ativar/desativar, trocar CRIT/WARN) para todos os perfis ativos. |
| Monitoração → Dispositivos → Detalhes da Máquina → *Resultados da coleta SCA desta máquina* | Resumo na legenda; alertas; pontuação, geral, OK/falhas e duração; falhas com valores observados e **Recomendação da solução** (comando/correção do benchmark + referência CIS); Reconhecer e Criar exceção manual; itens não avaliados (com recomendação) e em conformidade; comportamento observado; **Vulnerabilidades conhecidas (CVE)** com a coluna **Recomendação da solução** (versão corrigida ou mitigação do fornecedor). |
| Visão Geral e Dashboards | Os itens SCA e VULN entram nas estatísticas de itens por estado. |
| CLI no agente | `synapse-agent sca results`, `synapse-agent sca rules`, `synapse-agent sca run [--save]` e `synapse-agent checks results`. |

## Visão no agente (sem servidor)

```bash
sudo synapse-agent sca results --config /etc/synapse-agent/config.json
sudo synapse-agent sca rules   --config /etc/synapse-agent/config.json   # regras aplicadas e ajustes
sudo synapse-agent sca run     --config /etc/synapse-agent/config.json   # executa agora (não altera nada)
sudo synapse-agent checks results --config /etc/synapse-agent/config.json  # todos os checks, incluindo SCA
```

Use `--save` em `sca run` para gravar o resultado localmente e enviá-lo na próxima telemetria. No Windows, use `SynapseAgent.exe sca results --config "C:\ProgramData\SynapseAgent\config.json"`.

## Aprendizado de comportamento e falsos positivos

Alguns desvios são legítimos em uma máquina específica (conta administrativa corporativa, binário SUID aprovado, porta de aplicação). O SCA oferece três mecanismos:

**1. Aprendizado automático.** Só as regras marcadas como aprendíveis enviam os valores observados (contas privilegiadas, SUID/SGID fora da lista, portas de escuta, diretórios home abertos). Quando o mesmo valor aparece em execuções consecutivas (padrão 3, de 2 a 10), o servidor cria uma **exceção aprendida** e o item fica OK com "Coberto por exceção". Se o valor sumir, a exceção fica **obsoleta**; se surgir um valor novo sem cobertura, o item volta a WARN/CRIT.

**2. Exceções manuais.** Criadas por administrador ou operador com permissão de edição, com justificativa e auditoria.

**3. Reconhecer falha avaliada.** O item fica OK até o detalhe mudar; qualquer mudança gera novo alerta.

Regras de risco direto (senha vazia, UID 0 duplicado, SMBv1, UAC, login SSH root com senha) **não** são aprendíveis.

## Segurança do próprio SCA

* **Somente leitura**: o verificador lê arquivos e consulta ferramentas; não altera arquivos, serviços, Registro ou pacotes.
* **Sem shell arbitrário**: só executa o verificador embutido, com argumentos vindos do catálogo validado no servidor.
* **Validação no servidor**: perfis, IDs, estados, detalhes (até 300 caracteres, sem caracteres de controle), observações e inventário de pacotes são sanitizados antes de qualquer gravação.
* **Catálogos assinados**: bundles têm SHA-256 e HMAC-SHA256 por instalação; feed somente HTTPS para destinos públicos.
* **Limites de recurso**: 150 s por execução, 1 MiB de saída, `find` com profundidade limitada, 2.500 pacotes por inventário.
* **Sem reenvio desnecessário**: política com hash; o agente confirma o hash aplicado.
* **Auditoria**: ativação, frequência, perfis, aprovação/rejeição/rollback, importação, feed, ajustes, exceções e reconhecimentos.

## Remediação

Cada regra traz uma remediação curta, exibida no alerta e no detalhe. Ela não é aplicada automaticamente. Depois de corrigida, a próxima execução marca o item como OK, e o chamado vinculado é fechado se a regra de abertura/fechamento estiver configurada. Para CVEs, a remediação é atualizar o pacote (`apt upgrade`, `dnf update`, `apk upgrade`) após validar a versão corrigida mostrada no item.

## Procedimento recomendado de implantação

1. Atualize os agentes para a versão **1.4.1** (perfis múltiplos, política com hash e inventário de CVE só existem nela).
2. Em **Geral**, marque "Ativar a avaliação SCA nos agentes", deixe 1 execução por dia e o aprendizado ligado.
3. Em **Perfis de verificação**, confira que os agentes estão com o **Tipo** correto em Máquinas (Servidor, Desktop, Notebook…) e ative os perfis adicionais desejados para servidores e estações.
4. Em **Vulnerabilidades (CVE)**, ative o inventário (comece com 1 execução por dia e 40 CVEs).
5. Aguarde a primeira execução (até 24 h) e revise as pendências em **Catálogos e atualizações**.
6. Revise as falhas no painel da máquina, corrija o que for real e reconheça ou crie exceções para o que for legítimo.
7. Use **Conformidade (CIS Controls v8)** para priorizar os desvios mais comuns no cliente.
8. Depois de 3 a 4 execuções (exceções aprendidas), configure as regras de notificação/chamados por cliente ou tag.

## Limites conhecidos

* O SCA não faz correção automática.
* SSH: desde o agente 1.6.0 o valor efetivo das diretivas do `sshd_config` é calculado como o `sshd -T` faz: as diretivas `Include` são expandidas em ordem (caminhos relativos a `/etc/ssh`), blocos `Match` são ignorados para o valor global e vale o primeiro valor encontrado (as repetições são anuladas). Uma diretiva válida só dentro de `Match` (para usuários ou endereços específicos) não substitui o valor global. O item aparece UNKNOWN apenas quando o arquivo não pode ser lido (permissão) ou quando não há valor global nem padrão conhecido.
* Os catálogos SSG/STIG/HK cobrem seletivamente os critérios convertíveis para verificação somente leitura (441 regras); PAM, eficácia de sysctl em tempo de execução, GPO/Intune e políticas completas do Windows não são avaliados. Use as categorias, os ajustes por máquina e as exceções.
* As remediações SSH/sysctl dos catálogos SSG não aplicam persistência; valide antes de aplicar em produção.
* O mapeamento para o CIS Controls v8 é aproximado.
* Vulnerabilidades são baseadas em versão de pacote (OSV) e cobrem Linux; Windows não é avaliado nesta versão.
* Resultados SCA e VULN não interferem no estado de hosts SNMP (o coletor SNMP não executa SCA).

## Diagnóstico rápido

| Sintoma | Causa provável | Solução |
|---|---|---|
| Nenhum item `SCA …` aparece | SCA desativado, SO sem perfil (FreeBSD, macOS), nenhum perfil aplicável à categoria ou agente anterior a 1.3.0 | Ativar, revisar Perfis de verificação, atualizar o agente. |
| Item sem prefixo de perfil | Modo legado (nenhum perfil selecionado) | Esperado: CIS Nível 1 do SO. |
| Perfil novo não chega ao agente | Versão pendente de aprovação | Aprovar em **Catálogos e atualizações**. |
| "Fonte oficial com versão nova" | Nova *release* do SSG/HK | Instalar novo pacote do Synapse e aprovar as versões pendentes. |
| Feed falhou | URL inválida (não HTTPS, IP privado) ou offline | Verificar URL; o servidor tenta de novo no próximo ciclo mensal. |
| Nenhum item `VULN …` | Inventário desativado, distribuição sem base OSV ou agente antigo | Ativar em **Vulnerabilidades (CVE)**, atualizar o agente. |
| Primeira coleta ainda não aconteceu | Janela horária ativa e o agente está fora dela | Esperado: a primeira coleta aguarda a janela preferida (`primeira coleta adiada para a janela preferida` no log); depois, os intervalos ficam uniformes e independentes da janela. |
| Alerta "Sem resultado SCA há mais de 36 h" | Agente sem SCA (antigo, recém-ativado ou falha no verificador) | Atualizar o agente; rodar `synapse-agent sca run` na máquina. |
| Política não aplicada | O agente ainda não recebeu a nova telemetria | Aguardar o próximo ciclo (`synapse-agent status`). |
