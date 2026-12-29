# Checagens do agente para virtualização e containers

**Escopo:** checks locais de leitura do Synapse Agent para Proxmox, Hyper-V, Nutanix, Docker, Podman, Kubernetes, QEMU, libvirt e LXC. O agente não recebe configuração de APIs externas/credenciais de gerenciamento destas plataformas nesta versão, e este documento não habilita acesso remoto nem altera hosts. Fontes oficiais/upstream revisadas em 20/12/2026; validar sempre contra as versões efetivamente instaladas.

## Cobertura presente no agente

| Plataforma | Cobertura que o agente oferece agora | Limites importantes |
|---|---|---|
| Proxmox VE | Quando `pvesh` existe, executa somente `get /cluster/status` e `get /cluster/resources --type vm`; agrega quorum/nós online-offline, total e estados de VMs/CTs e capacidade CPU/memória. Resumos não incluem nomes/IDs de guests. | É uma consulta local autenticada pela identidade do serviço (não uma API remota configurável no painel). Revisar ACL da conta; não executar o agente como root só para habilitar o check. Storage, tarefas, snapshots, HA e certificados continuam fora. |
| Hyper-V | Check PowerShell embarcado agrega estados, maior `CPUUsage` e memória atribuída total com `Get-VM`, sem ativar Resource Metering. | Script depende do módulo e permissões locais. Microsoft não documenta grupo Hyper-V garantidamente read-only para todos os cmdlets. Validar ACL/WMI em laboratório, sem assumir least-privilege. Estado off/saved não é alerta automático: falta política por VM/estado esperado. |
| Nutanix AHV / Prism | Sem check de gerenciamento Prism ou de saúde AHV. | APIs e autenticação variam por Prism Element/Central, AOS e release. A próxima integração precisa usar endpoint/versão confirmados no Explorer/OpenAPI e RBAC Viewer mínimo; segredo deve ser fornecido por configuração protegida. Nunca usar conta administrativa, desabilitar TLS, acessar CVM por shell, ou tratar POST genérico como consulta. Sem credenciais/configuração explícita não é possível afirmar saúde de VMs/cluster. |
| Docker Engine | Checks nativos agregam execução/parada/unhealthy e, via `docker stats --no-stream`, maior CPU/memória percentual dos containers ativos. `stdout` limitado e nenhuma saída por container é enviada. | O grupo `docker`/socket concede, na prática, privilégio de nível root; chamada fixa não torna o socket read-only. Não ampliar acesso ao socket ao agente; preferir bridge/proxy GET com allowlist mantida separadamente. CPU >100% é possível em multi-core e não recebe limiar padrão; 80/95% é aplicado somente à memória percentual. |
| Podman | `podman ps --all --format json` agrega estado/health; `podman stats --no-stream --format json` soma apenas máximos percentuais de CPU/memória, sem nomes nem dados brutos. | Opera apenas no escopo do usuário do agente. API/socket não oferece RBAC read-only por endpoint; não habilitar TCP nem acesso rootful. Falha de stats é `UNKNOWN`, não zero. Em rootless, métricas de rede não são consideradas. |
| Kubernetes | Catálogo reconhece `kubelet` e `k3s` no inventário geral de serviços. | Não consulta API Server nem kubeconfig automaticamente: kubeconfig pode conter tokens/chaves e plugins de credenciais executáveis; a API exige RBAC dedicado e escopado. Uma integração futura deve limitar-se a `get/list` nos recursos necessários, sem `secrets`, `exec`, `logs` ou verbos mutáveis. Metrics API é opcional; indisponibilidade não deve virar zero. |
| QEMU | Não há conexão QMP direta. A detecção de processo/serviço não é apresentada como saúde do guest. | QMP não oferece perfil de autorização read-only por conexão documentado nas fontes revisadas. O cliente futuro precisaria de socket Unix individual, ACL operacional e allowlist estrita de comandos de consulta; nunca TCP público, `human-monitor-command`, comandos `x-*` ou controles de VM. CPU/memória via QMP não será anunciada até contrato e versões serem confirmados. |
| libvirt / KVM | `virsh --readonly ... domstats --all --state --cpu-total --balloon --block --interface` resume contagem/estado, CPU-time e RSS disponível por ACL, sem publicar nomes. VM pausada é WARN informativo, não ação. | Requer URI/ACL de leitura efetivas; ACL filtrada não prova ausência de domínio. Os valores CPU-time e RSS são totais/counters (não delta/rate). Não substitui QMP, não cobre storage/network pools nem política esperada por VM; não eleva privilégios. |
| LXC clássico | Lista containers definidos e ativos com dois comandos fixos `lxc-ls`; calcula definidos/ativos/parados sem retornar nomes. Inventário incompleto resulta em `UNKNOWN`. | Não cobre LXD/Incus, consumo cgroup ou múltiplos `lxcpath`; snapshots entre as duas consultas podem divergir. Não usa `sudo`, `lxc-attach` nem lê configuração/rootfs. |

Os checks locais Linux de Podman, libvirt, LXC e Proxmox são condicionais à presença de seus binários. Falha de acesso, timeout, saída excessiva ou JSON inválido resulta em `UNKNOWN`, não em zero/healthy. Os comandos usam allowlist fechada, sem shell nem argumentos externos; cada invocação tem timeout de 2 s e `stdout` de até 256 KiB. Checks Docker usam as mesmas proteções e timeout de 3 s. Resultado agregado não grava nomes individuais nos logs; o cache do conjunto de checks nativos é de 5 minutos. QEMU autônomo ainda não usa QMP.

## Segurança e instalação

Os novos comandos são selecionados por IDs internos de uma allowlist fechada. Não há entrada de host/usuário no executável ou nos argumentos, shell intermediário, stdin, captura de stderr, mutações, exec dentro de VM/container ou elevação automática. Isso limita o comportamento deste check, mas não cria uma barreira de autorização do sistema operacional: a própria identidade do serviço precisa ter os direitos necessários ao comando. Use a menor identidade possível e valide permissões no host de homologação antes da implantação.

Os antigos checks declarativos DNS/TCP/TLS/HTTP/SSH foram removidos do servidor e do agente. As verificações por API REST continuam disponíveis em **Monitoramento → Agentes, Chaves e SNMP**; elas consultam apenas endpoints e itens configurados pelo administrador. Os checks locais de virtualização e containers descritos acima permanecem independentes dessa funcionalidade aposentada.

## Checagens nativas em Go: compatibilidade verificada nas versões 1.6.3–1.6.7; consulte o manifesto para a versão publicada.

Além dos scripts embarcados, o agente executa cinco checagens nativas em Go (`NTP / Clock Sync`, `Docker Containers`, `OS Updates & Reboot`, `Security Logs` e `Filesystem Inodes & Mounts`). No Windows, elas foram revisadas nas versões 1.6.3 a 1.6.5:

| Check | Comportamento verificado no agente 1.6.7 e no código atual. |
| --- | --- |
| **Synapse: OS Updates & Reboot** | Consulta a Windows Update Agent (WUA, COM `Microsoft.Update.Session`) para atualizações de software pendentes e ocultas, e marca reboot pendente pelos registros `WindowsUpdate\Auto Update\RebootRequired` e `Component Based Servicing\RebootPending`. Métricas: `updates_pending` (Warn 5), `security_updates_pending` (Warn 1, Crit 5) e `reboot_required` (Warn 1). A direção de cada limiar vai no performance data (`~` antes do número = mínimo), então limiares configurados na web nunca invertem o alerta (ver **6.4 Limiares por item** em [INSTALACAO_AGENTES.md](INSTALACAO_AGENTES.md)). Máquina sem pendências fica **OK**. |
| **Synapse: Security Logs** | Conta, na última hora, logons falhos (4625 e 4771), contas bloqueadas (4740), limpeza do log de segurança (1102) e alertas do Defender (1116/1117). Desde a 1.6.5, "nenhum evento no período" conta como **0** (antes virava UNKNOWN); o canal do Defender inexistente aparece como "Defender: log ausente" (comum com outro antivírus) e um erro real de permissão mostra o motivo ("sem permissão para ler o Event Log Security…"). Timeout de 15 s. Rode o serviço como SYSTEM para ler o log Security. |
| **Synapse: Windows Antivirus** | Desde a 1.6.4 detecta Microsoft Defender, **Sophos, Bitdefender, Kaspersky, ESET, CrowdStrike (Falcon) e SentinelOne** pelo Security Center (`root/SecurityCenter2`), registro de programas instalados, serviços e processos. Métricas: `av_active_products` (mínimo, CRIT em 0), `av_enabled` (proteção em tempo real, CRIT em 0) e `sig_age_days` (Warn 7 / CRIT 14 dias). O Defender desligado porque outro produto assumiu não é falha; sem nenhum produto ativo o item fica **CRIT**. Tabela de fontes por produto em [INSTALACAO_AGENTES.md](INSTALACAO_AGENTES.md), seção **Check Synapse: Windows Antivirus**. |

Todas as coletas PowerShell do Windows usam saída **UTF-8** desde a 1.6.3 (nomes de serviços, discos e fabricantes com acentos corretos). Os checks nativos são só leitura, usam timeout próprio e retornam `UNKNOWN` com o motivo quando o recurso não está acessível, nunca zero.

## Testes e validação

Cobertura automatizada adicionada no agente:

- parsing Docker e Podman com containers em execução, parados, healthy/unhealthy, stats agregadas, JSON vazio e inválido;
- parsers Proxmox (quorum/nós/guests/capacidade) e libvirt `domstats` com fixtures sintéticas;
- LXC definidos/ativos/parados e fechamento da allowlist, rejeitando IDs desconhecidos;
- limite de 256 KiB de stdout;
- reconhecimento já existente de serviços Proxmox, Hyper-V, Podman, kubelet/K3s, libvirt e QEMU guest agent;
- contrato de parsing do check Hyper-V.

Execute `cd synapse-agent && go test ./...`. O teste não exige Docker/Podman/libvirt/LXC, não abre conexões reais e não altera containers/VMs. Compilações cruzadas validam build; elas não equivalem a integração com Hyper-V, Prism, Proxmox, API Server, QMP ou hypervisor real. Nenhum endpoint de produção foi consultado. Integração real, quando desejada, deve usar ambiente descartável e contas/tokens de leitura dedicados; não teste permissões por meio de operações de escrita em produção.

## Próximas etapas para cobertura completa

1. Criar interface administrativa e política tipada para escopo/estado esperado/limiares, com auditoria, remoção/rotação e segredos criptografados no servidor; não reaproveitar checks de reachability.
2. Implementar API remota opt-in para Nutanix e configuração de cluster Kubernetes com RBAC mínimo (`get/list/watch`) e TLS validado; atualmente não há tipos de política, interface de credenciais ou ingestão de resultados específicos.
3. Validar por versão Proxmox API Viewer, Prism OpenAPI, Kubernetes e drivers QMP/libvirt/LXC; QEMU autônomo requer socket Unix configurado e allowlist QMP limitada.
4. Expor thresholds/estado esperado, retenção e intervalo apenas após definir armazenamento e cardinalidade; manter descoberta aprovada e sem série por entidade efêmera.
5. Adicionar fixtures versionadas, testes negativos, carga e integração opt-in em laboratório para cada adaptador. Os parsers locais adicionados neste incremento têm testes sintéticos; não houve conexão com hypervisors/hosts reais.

## Referências oficiais usadas na revisão

- Proxmox: [Administration Guide](https://pve.proxmox.com/pve-docs/pve-admin-guide.html), [API Viewer](https://pve.proxmox.com/pve-docs/api-viewer/), [pveum(1)](https://pve.proxmox.com/pve-docs/pveum.1.html).
- Microsoft Hyper-V: [Get-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vm?view=windowsserver2025-ps), [Msvm_ComputerSystem](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-computersystem), [Access to WMI Namespaces](https://learn.microsoft.com/en-us/windows/win32/wmisdk/access-to-wmi-namespaces).
- Nutanix: [API Reference](https://www.nutanix.dev/api-reference/), [v4 API Introduction](https://www.nutanix.dev/api-reference-v4/), [Built-in Roles](https://portal.nutanix.com/docs/Nutanix-Security-Guide-v7_6:ssp-ssp-built-in-roles-pc-r).
- Docker: [Engine API](https://docs.docker.com/reference/api/engine/), [Protect daemon access](https://docs.docker.com/engine/security/protect-access/), [Linux post-install security](https://docs.docker.com/engine/install/linux-postinstall/).
- Podman: [system service/API security](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html), [OpenAPI](https://docs.podman.io/en/latest/_static/api.html), [stats](https://docs.podman.io/en/latest/markdown/podman-stats.1.html).
- Kubernetes: [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/), [API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/), [resource metrics](https://kubernetes.io/docs/tasks/debug/debug-cluster/resource-metrics-pipeline/).
- QEMU: [QMP protocol](https://www.qemu.org/docs/master/interop/qmp-spec.html), [QMP reference](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html), [system emulator manual](https://www.qemu.org/docs/master/system/qemu-manpage.html).
- libvirt: [URI](https://libvirt.org/uri.html), [authentication/sockets](https://libvirt.org/auth.html), [ACL](https://libvirt.org/acl.html), [virsh domstats](https://www.libvirt.org/manpages/virsh.html#domstats), [test driver](https://libvirt.org/drvtest.html).
- LXC clássico: [lxc-ls(1)](https://linuxcontainers.org/lxc/manpages/man1/lxc-ls.1.html), [lxc-info(1)](https://linuxcontainers.org/lxc/manpages/man1/lxc-info.1.html), [security](https://linuxcontainers.org/lxc/security/).
