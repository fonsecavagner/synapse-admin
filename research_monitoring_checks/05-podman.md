# Recomendações de checks para Podman

**Recomendação:** implementar primeiro um coletor Go local, somente leitura, com acesso rootless ao socket Unix Podman e checks de estado, saúde e disponibilidade. Usar a API nativa Libpod para descobrir containers e pods e colher atributos de recursos; coletar systemd/Quadlet em uma trilha opcional. O socket concede ao cliente poder de executar código como o usuário dono do serviço, por isso o agente deve usar identidade dedicada e não deve receber acesso ao socket rootful por padrão. [1] [2]

## Checks priorizados

| Prioridade | Método e valor | Risco e mitigação |
|---|---|---|
| P0 — disponibilidade/API | Conectar ao socket Unix rootless configurado, chamar `/libpod/_ping` e registrar versão/latência/erro. A API Libpod é distinta da camada compatível com Docker; rootless usa `$XDG_RUNTIME_DIR/podman/podman.sock`, rootful usa `/run/podman/podman.sock`. [1] [2] | O serviço é ativado sob demanda pelo systemd e pode encerrar após inatividade: conexão bem-sucedida requer esperar a ativação dentro de timeout. Não interpretar socket ausente como daemon falho sem configuração; reportar “não configurado/inacessível”. [1] |
| P0 — estado de containers e pods | `GET /libpod/containers/json?all=true` e endpoints de listagem/inspect de pods; alertar em estados esperados divergentes, reinícios crescentes e container/pod parado. A listagem Libpod oferece estado, reinícios, pod associado, filtro por status/health/volume; endpoints incluem stats e inspect. [2] | Inventário pode conter workloads efêmeros ou deliberadamente parados. Aplicar allowlist/labels e estado esperado configurável; ignorar objetos infra quando adequado. Paginar/limitar coleta e normalizar mudanças de versão da API. |
| P0 — health | Consultar o estado de health configurado via inspect/listagem; alertar em `unhealthy` ou transição prolongada `starting`. Podman suporta healthchecks regulares e de startup, período de graça e limites de tentativas. [2] [3] | Healthcheck pode não existir; expor “não configurado”, não “saudável”. Não disparar `/healthcheck/run` por padrão: isso executa o comando definido pelo workload e altera carga/estado observado. |
| P1 — cgroup/recursos | Consultar endpoint Libpod de stats em amostragem não-streaming e produzir CPU, memória/limite, I/O de bloco e PIDs com unidades documentadas pela API. A documentação de `podman stats` lista esses campos. [2] [4] | Medições dependem de cgroup/runtime e têm custo. Amostrar em intervalo moderado, limitar containers e impor timeout; rootless não reporta métricas de rede e o próprio Podman documenta limitações de atribuição. Marcar métrica indisponível em vez de zero. [4] |
| P1 — volumes/mounts | Inspecionar mounts associados a containers e inventariar volumes nomeados; alertar em mount esperado ausente ou volume referenciado sem existência. API de listagem expõe mounts e filtro por volume; Quadlet tem tipo `.volume`. [2] [5] | A API de metadados não prova que aplicação consegue ler/escrever. Não fazer escrita de teste em dados reais; validar apenas presença/configuração, e deixar teste de I/O opt-in em volume descartável. |
| P1 — systemd/Quadlet | Opcionalmente ler estado de units system/user por interface systemd autorizada, comparar unit gerada com container/pod esperado e sinalizar falhas/restarts. Quadlet gera serviços systemd a partir de `.container`, `.pod`, `.volume` e outros arquivos, em caminhos rootful e rootless. [5] | Nem todo container é gerenciado por Quadlet. Não presumir unit para cada container; configurar a correlação. Leitura systemd pode expor dados operacionais: filtrar nomes e campos permitidos. |
| P2 — restart/configuração | Alertar por incremento de contador de restarts, `Restarting`, OOM e saída inesperada; cruzar estado desejado com política systemd/Podman, sem reiniciar automaticamente. A API de inspect expõe estados como `Restarting` e `OOMKilled`; Quadlet permite configurar `Restart=` em seção `[Service]`. [2] [5] | “Reiniciar” é ação disruptiva e monitoramento deve ser passivo; enviar alerta, não chamar endpoint de restart. Comparar reinícios em janela usando contador persistido no agente/servidor. |

## Método e segurança do agente Go

Usar cliente HTTP Go com transporte Unix configurado explicitamente, JSON estrito e endpoints apenas GET em operação normal. Descobrir versão via ping e negociar endpoints/capacidades; limitar tamanho de resposta, número de objetos e concorrência. Definir deadlines por conexão e requisição, contexto cancelável e cache curto para reduzir chamadas e custo. Não usar shell, `podman exec`, comandos arbitrários nem avaliação de templates; uma implementação CLI alternativa só deve chamar subcomandos fixos, com argumentos fixos, timeout e saída limitada.

Preferir socket rootless de usuário dedicado, permissões Unix/ACL restritas ao agente e dados mínimos; o caminho rootless padrão está sob runtime do usuário. A documentação alerta que o socket concede acesso completo às funções Podman e execução de código como usuário do serviço. Não expor TCP nem socket rootful; se acesso remoto for indispensável, preferir encaminhamento SSH, ou TLS mútuo se houver endpoint TCP. [1] A ativação systemd sob demanda evita manter o serviço API em execução continuamente, mas o coletor deve tolerar reativação e timeout de inatividade. [1]

## Integração comparável e gaps

Checkmk documenta integração específica `mk_podman.py`, via API/socket Unix ou CLI, com status do host, containers e pods, dados de inspect/stats e piggyback para representar containers como hosts. É evidência de checks operacionais úteis, não prescrição para reutilizar protocolo/semântica de outro runtime. [6] Não foi assumido suporte Podman em checks genéricos de Docker de outras ferramentas. Para Checkmk, os checks devem respeitar a configuração escolhida de rootless/rootful e a disponibilidade de métricas por ambiente.

**Gaps:** a documentação consultada não garante uniformidade de métricas de rede em rootless, nem uma equivalência universal entre estado systemd e estado de container. Endpoints/campos devem ser validados contra a versão instalada do Podman; a documentação API declara versões próprias e mantém também uma camada compatível com Docker, mas este desenho usa Libpod. [1] [2] O artigo Checkmk detalha integração de monitoramento, mas não estabelece que todos os ambientes rootless tenham acesso ao socket sem configuração de identidade/permissões. [6]

## Referências

[1]: https://docs.podman.io/en/latest/markdown/podman-system-service.1.html "podman-system-service — API service, sockets e segurança"
[2]: https://docs.podman.io/en/latest/_static/api.html "Podman REST API — referência Libpod"
[3]: https://docs.podman.io/en/latest/markdown/podman-healthcheck.1.html "podman-healthcheck — healthchecks"
[4]: https://docs.podman.io/en/latest/markdown/podman-stats.1.html "podman-stats — métricas de recursos"
[5]: https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html "podman-systemd.unit — Quadlet"
[6]: https://docs.checkmk.com/latest/en/monitoring_podman.html "Checkmk — Monitoring Podman"
