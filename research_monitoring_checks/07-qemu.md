# Monitoração de QEMU standalone: recomendações para Synapse

Para instâncias QEMU lançadas diretamente, Synapse deve monitorar o processo e consultar a interface QMP local com uma lista fixa de comandos exclusivamente de leitura. QMP é protocolo de controle de máquina: não o exponha à rede nem permita que o coletor envie comandos mutantes. Esta recomendação trata somente QEMU standalone; instalações gerenciadas por libvirt pertencem a um caminho de coleta sibling e não devem ser coletadas novamente por QMP/processo, evitando duplicidade e conflitos de autoridade.

| Prioridade / check | Valor | Método | Risco e tratamento |
|---|---|---|---|
| P0 — Processo QEMU e identidade | Detecta saída/crash, reinício e processo não esperado; distingue processo vivo de guest saudável. | Descoberta pelo serviço/processo com PID, executável/args normalizados, uptime e associação a socket QMP configurado. | Processo presente só prova que o emulador existe; não prova que guest executa. Evitar expor linha de comando que possa conter segredos. |
| P0 — Estado de execução | Diferencia running, paused, shutdown, guest-panicked, io-error, prelaunch e estados de migração. | QMP `query-status`; alertar por estado versus política/expectativa do host, não tratar todo `running=false` como falha. | Consulta somente de leitura. Capturar transições/eventos quando conectado; ausência de evento não substitui polling após desconexão. |
| P1 — I/O por disco | Taxas e erros ajudam a detectar stalls e degradação. | QMP `query-blockstats`; calcular deltas de contadores de operações, bytes e erros por dispositivo, mantendo identidade estável (`device`, `node-name`, `qdev`). | Métricas variam com backend/versão e contadores podem reiniciar; tratar reset/overflow e ausência de campo. Não sondar em alta frequência. |
| P1 — vCPU / runtime | Capacidade configurada e diagnóstico de runtime. | `query-cpus-fast` para inventário de vCPU; CPU do processo via contadores do SO e deltas de CPU/tempo. | Número de vCPUs não mede utilização do guest. O percentual do processo inclui trabalho do emulador e não é equivalente a CPU consumida dentro do guest. |
| P1 — Migração e pausa | Evita falso positivo em transições intencionais e detecta pausa prolongada. | Correlacionar `query-status` (inclui `inmigrate`, `postmigrate`, `finish-migrate`) com eventos e política operacional; `query-migrate` quando migração estiver configurada. | Não iniciar, pausar ou cancelar migração pelo monitoramento. Janela de tolerância e estado esperado devem vir da operação Synapse. |
| P2 — Memória balloon | Indicador de memória livre/total reportada pelo driver, quando disponível. | Se existir dispositivo virtio-balloon, ler propriedade QOM `guest-stats` após polling configurado e observar `last-update`. | Não presumir suporte: campo ausente/`-1` significa indisponível e `last-update=0` pode indicar falta de resposta/suporte. Ativar polling altera configuração; não fazer isso automaticamente em runtime sem aprovação. |
| P2 — Sinal de vida do guest | Separa saúde do guest da vida do processo. | Guest Agent opcional: `guest-ping` e, se autorizado, `guest-info`; manter resultado como check distinto. | Requer agente e canal no guest; indisponibilidade do agente não deve derrubar o check do host/QEMU. QGA inclui comandos mutantes, portanto não aceitar RPC arbitrário. |
| P2 — Saúde do host | Contexto para saturação que afeta múltiplos guests. | SO: CPU, memória, pressão e espaço/inodes nos volumes de imagens; associar a dispositivos QEMU. | Métricas de host não provam saúde do guest; agregar separadamente. |

## Fronteira de confiança e implementação

QMP usa mensagens JSON de requisição/resposta e aceita comandos do cliente. A documentação de invocação permite QMP por socket; prefira Unix-domain socket em diretório restrito, com dono/grupo e ACL mínimos, em vez de TCP. QMP não deve ser tratado como API inerentemente read-only. O agente Go de Synapse deve usar transporte local, timeout curto por conexão/comando, limites de tamanho/concorrência, parsing resiliente a eventos assíncronos e uma allowlist explícita de consultas por nome. Recusar qualquer comando ou argumento fora do conjunto; não interpolar entrada em shell, não executar shell arbitrário, nem oferecer proxy QMP genérico. `qmp_capabilities` é necessário para iniciar o modo de comandos; depois disso restringir operações permitidas a consultas escolhidas. [1] [2] [3]

A telemetria deve separar três níveis: (1) processo QEMU do host, (2) estado de execução visto pelo monitor, e (3) saúde/atividade dentro do SO guest, que exige Guest Agent ou monitoramento instalado no guest. Checkmk documenta agentes Linux, mas não foi localizada documentação oficial sua para descoberta/telemetria de processos QEMU standalone. Zabbix documenta monitoramento nativo de VMs para VMware; essa página não documenta QEMU/KVM standalone. Portanto, não atribuir suporte oficial QEMU a essas funções. Um agente Go específico pode preencher a lacuna, sem duplicar coleta quando libvirt for o gestor. [8]

## Gaps e limites

A documentação QEMU oferece interfaces e campos, não uma política universal de limiares nem garantias de baixo overhead para qualquer frequência de polling. Não há cobertura nesta pesquisa de uma integração oficial de Checkmk, Zabbix, Nagios ou PRTG para QEMU standalone via QMP. `x-accel-stats` é explicitamente instável/experimental e voltado a debugging, portanto não é check-base de produção. Balloon stats dependem do dispositivo, driver convidado, atualização e versão; só coletar quando presentes. O percentual de CPU por vCPU no guest não é inferível apenas por inventário de `query-cpus-fast`; precisa de dados adicionais específicos do SO guest ou counters adequados. [1] [4] [5]

## Referências

[1]: https://qemu-project.gitlab.io/qemu/interop/qemu-qmp-ref.html "QEMU QMP Reference Manual"
[2]: https://www.qemu.org/docs/master/system/invocation.html "QEMU System Invocation"
[3]: https://qemu.readthedocs.io/en/stable-11.0/interop/qmp-spec.html "QEMU Machine Protocol Specification — QEMU 11.0.5"
[4]: https://qemu-project.gitlab.io/qemu/interop/virtio-balloon-stats.html "Virtio balloon memory statistics"
[5]: https://qemu-project.gitlab.io/qemu/interop/qemu-qmp-ref.html "QEMU QMP Reference Manual — accelerator and block statistics"
[6]: https://qemu.readthedocs.io/en/stable-11.0/interop/qemu-ga.html "QEMU Guest Agent — QEMU 11.0.5"
[7]: https://qemu.readthedocs.io/en/stable-11.0/interop/qemu-ga-ref.html "QEMU Guest Agent Protocol Reference — QEMU 11.0.5"
[8]: https://www.zabbix.com/documentation/current/en/manual/vm_monitoring "Zabbix Documentation: Virtual machine monitoring"

**Datas consultadas:** documentação QEMU master consultada em 20/12/2026; páginas QEMU stable-11.0 e Zabbix current consultadas em 20/12/2026. A página Zabbix descreve VMware, não QEMU/KVM. A documentação QEMU master pode evoluir e informa versão 11.1.94 no índice.