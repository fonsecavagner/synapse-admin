# Checks iniciais e avançados para libvirt

Recomenda-se um coletor Go de baixo overhead conectado diretamente à API libvirt, com conexão somente leitura; use polling curto para estado e métricas de domínio, polling mais espaçado para inventário/capacidade e callbacks de eventos para mudanças quando disponíveis. A API expõe estado, CPU, memória balloon, I/O de bloco e interface, além de APIs próprias para pools, networks, snapshots e eventos.[1][2][3][4][5] Checkmk documenta o modelo de agente executado no host em intervalos definidos, extensível por plugins, e transporte protegido pelo Agent Controller; sua documentação consultada não fornece por si só um contrato de checks libvirt.[6]

| Prioridade / conjunto | Check e benefício | Método e periodicidade sugerida | Risco / limite |
|---|---|---|---|
| P0 — inicial | Saúde da conexão, identidade do driver e contagem de domínios ativos/inativos; detecta indisponibilidade e mudanças de inventário. | Abrir `virConnectOpenReadOnly` com URI explícita; consultar lista e tipo/capabilities. A cada 30–60 s. | `virConnectGetType` retornar `QEMU` não prova aceleração KVM; não inferir KVM apenas pelo nome.[1] |
| P0 — inicial | Estado e motivo por domínio; CPU acumulada/uso derivado e memória corrente, disponível/balloon; alertas de VM parada ou pressão de recursos. | `virDomainGetState` e `virDomainListGetStats` com grupos STATE, CPU, BALLOON; intervalo 30–60 s. | Recursos e campos dependem do driver/hypervisor; interpretar CPU como delta entre amostras e memória como métrica disponível no driver.[2] |
| P0 — inicial | Leitura/escrita e erros/drops por disco e interface; identifica carga e falhas no caminho de I/O. | Estatísticas de bloco e interface (ou grupos BLOCK/ I/O e NET em domain stats); amostrar a cada 30–60 s. | Contadores podem não ser suportados para todos os dispositivos/drivers; evitar interpretar ausência como zero.[2] |
| P1 — inicial | Pool ativo/inativo, capacidade, alocação e espaço disponível; alerta de pool indisponível ou baixo espaço. | `virStoragePoolGetInfo` e lista de pools; a cada 2–5 min. | `virStoragePoolRefresh` atualiza a lista de volumes e pode envolver servidor remoto/dispositivos; não executar em cada ciclo sem necessidade.[3] |
| P1 — inicial | Estado das redes virtuais, persistência/autostart, bridge e configuração de forward; aponta rede definida mas inativa ou deriva de configuração. | Listar redes, `virNetworkIsActive`, `virNetworkGetXMLDesc`, `virNetworkGetAutostart`; a cada 2–5 min. Métricas RX/TX por vNIC vêm das estatísticas da interface do domínio. | XML descreve a configuração, não prova conectividade de ponta a ponta; checks de reachability podem pertencer a camada separada.[2][4] |
| P1 — avançado | Eventos de ciclo de vida de domínio e, quando suportado, de rede/pool; reduz atraso de detecção sem aumentar polling. | Registrar callbacks `virConnectDomainEventRegisterAny`, `virConnectNetworkEventRegisterAny` e eventos de pool; manter polling de reconciliação a cada 1–5 min e após reconexão. | Requer event loop; reconexões e eventos não recebidos exigem reconciliação periódica. Cobertura varia conforme versão/driver.[2][3][4] |
| P2 — avançado | Inventário de snapshots e tendência de quantidade/idade; evidencia retenção e snapshots órfãos para revisão operacional. | `virDomainListAllSnapshots` e metadados em 15–60 min ou sob demanda; gerar alerta por política local. | Listar snapshots não mede espaço real ocupado nem confirma recuperabilidade; não executar criação/reversão/exclusão num check read-only.[5] |
| P2 — avançado | Latência, filas, erros de I/O, drops e contadores de vCPU; diagnóstico de contenção mais detalhado. | Campos opcionais de BLOCK/NET/VCPU em `virDomainListGetStats`; 1–5 min conforme cardinalidade/custo. | Validar disponibilidade/custo por versão e driver; escolher apenas campos necessários.[2] |

## Segurança e escopo

Use a API nativa libvirt em vez de invocar `virsh`, sobretudo sem interpolar comandos dinâmicos. `virConnectOpenReadOnly` restringe a conexão às operações permitidas em modo leitura.[1] Localmente, use o socket read-only e permissões/grupo restritos; os nomes convencionais são `libvirt-sock-ro` e `libvirt-sock`, mas a documentação de remote support indica permissões padrão específicas que devem ser revisadas no ambiente.[7] Para acesso remoto, prefira TLS autenticado ou SSH; a documentação libvirt desaconselha TCP não criptografado em produção. SASL também pode ser configurado em serviços libvirt conforme deployment, mas não foi detalhado pelas páginas consultadas; validar guia de configuração da versão instalada.[7] Evite coletar métricas de processos QEMU fora da API: não duplicar monitoramento de QEMU standalone. Implemente perfil/driver distinto para QEMU/KVM e LXC; libvirt possui drivers de hypervisor separados, e métricas com suporte variam.[8] Não trate `QEMU` como confirmação de KVM.[1]

As periodicidades desta tabela são recomendações iniciais de projeto, não valores normativos das fontes. Ajuste-as por número de domínios, versão libvirt, latência da conexão e orçamento de carga; manter reconciliação por polling mesmo com eventos.

## Referências

[1]: https://libvirt.org/html/libvirt-libvirt-host.html "libvirt API: host and connection functions"
[2]: https://libvirt.org/html/libvirt-libvirt-domain.html "libvirt API: domain functions and statistics"
[3]: https://libvirt.org/html/libvirt-libvirt-storage.html "libvirt API: storage pools and volumes"
[4]: https://libvirt.org/html/libvirt-libvirt-network.html "libvirt API: network functions and events"
[5]: https://libvirt.org/html/libvirt-libvirt-domain-snapshot.html "libvirt API: domain snapshots"
[6]: https://docs.checkmk.com/latest/en/wato_monitoringagents.html "Checkmk: Monitoring agents"
[7]: https://libvirt.org/remote.html "libvirt: Remote support"
[8]: https://libvirt.org/drivers.html "libvirt: Internal drivers"

Fontes consultadas em 2026-12-20. Páginas de documentação web atuais, sem data editorial explícita na página consultada.