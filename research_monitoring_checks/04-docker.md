# Checks de monitoramento para Docker Engine

Priorize disponibilidade do daemon, estado/health/restarts e recursos dos containers em execução; inventário e armazenamento podem ser menos frequentes. A API Engine consulta objetos e métricas; cgroups fornecem contadores Linux. Não há cadência universal ou benchmark oficial de overhead; os intervalos são pontos iniciais a validar por carga e escala. [1] [2] [3]

| Prioridade | Sinal | Método preferido | Risco / controle |
|---|---|---|---|
| P0 | Daemon acessível; info/version e contagens de containers | API: `/_ping`/`/info` e lista de containers. Zabbix separa ping e coleta info. | Timeout curto e alerta por falha persistente; diferenciar daemon fora do ar de coletor sem acesso. Poll a cada 30–60 s é um ponto inicial, com timeout de poucos segundos. [1] [4] |
| P0 | Estado, saída não zero, reinícios, OOM e health | API: listagem + inspect por container; healthcheck é estado separado do estado de execução. Eventos `die`, `restart`, `oom` e `health_status` dão detecção imediata. | Alarmar após confirmação/debounce, não em cada transição; health existe somente se imagem/container definiu `HEALTHCHECK`. Limitar amostra de saída de health: Docker guarda texto stdout/stderr, até 4096 bytes. [2] [3] [5] |
| P1 | CPU, memória/limite, PIDs; opcional I/O e rede | API `GET /containers/{id}/stats` em uma coleta pontual; coletar apenas containers em execução. Alternativa Linux: ler cgroup CPU/memory/io/pids no host. | API retorna fluxo por padrão; usar leitura não-stream (`stream=false`, one-shot) e não abrir polling separado para cada campo. Começar em 30–60 s; cgroup evita chamadas repetidas à API, mas requer mapear ID/caminho e cgroup v1/v2. Não assumir campos idênticos entre versões: cgroup v2 omite alguns. CPU/memória e PIDs bastam no perfil-base; IO/rede sob demanda. [2] [6] |
| P1 | Limites configurados versus uso | API inspect/HostConfig ou cgroups para comparar uso com quota/limites; monitorar também ausência de limite onde política exige. | Uso alto sem denominador (limite) engana. Docker permite container sem restrições padrão; limites e suportes dependem do kernel. [7] |
| P1 | Disco do host/área Docker, logs e data usage | Agente do host para filesystem e espaço livre; `GET /system/df` periódico para uso de containers, imagens, volumes e build cache. Inspecionar driver/opções de log e aplicar rotação conforme política. | Não ler/transportar logs completos como check de métrica. Driver `json-file` padrão não rotaciona por padrão e pode consumir disco; `local` rotaciona. `system/df` detalhado menos frequente (p.ex. 5–15 min) que filesystem. [8] [9] |
| P2 | Imagens, volumes e redes | API de inventário, eventos e `system/df`; mudança/evento mais barato e útil que varredura constante. Resumo a cada 5–15 min; inventário detalhado em janela maior. | Alta cardinalidade em IDs/tags e objetos efêmeros; filtrar por projeto/labels e reter inventário necessário. Não alertar por todo pull/tag/mount sem regra de política. [1] [8] [10] |
| P1 | Eventos do daemon | Assinar `GET /events`, filtrar tipos relevantes (container, image, volume, network, daemon) e retomar com timestamp após desconexão. | Stream é contínuo e pode gerar volume; filtrar eventos e evitar transformar cada ID efêmero em série permanente. API/events não substitui estado periódico de reconciliação. Docker CLI documenta retenção de somente os últimos 256 eventos no modo descrito. [5] [10] |

## API, cgroups e custo de coleta

Prefira API para Synapse: evita dependência de caminhos internos e cobre info, inspeção, stats, inventário e eventos. Derive vários campos de um payload; o template oficial Zabbix declara coleta bulk e descoberta filtrável. [1] [4]

Em Linux, cgroups expõem CPU, memória e I/O; a estrutura difere entre v1/v2 e driver, e usa ID longo do container. Restrinja leitura direta. Cgroups não substituem health/estado nem se aplicam universalmente a Windows. Para reduzir overhead, evite requests por campo e streams por container; use coleta pontual, filtros e agregação. [2] [6]

## Segurança operacional

Não exponha API TCP sem TLS: a Docker recomenda socket Unix por padrão, SSH ou TLS mútuo; acesso ao daemon equivale a poder criar containers com acesso ao filesystem do host. Não monte `/var/run/docker.sock` em coletor/container salvo necessidade comprovada: permissões do socket controlam acesso, e quem controla o daemon é altamente privilegiado. Prefira agente no host, identidades/acesso mínimos e, quando possível, autorização granular; não conceda grupo `docker` por conveniência. Defina timeout para cada request e reconexão limitada para stream. Evite executar shell arbitrário via agente de monitoramento. Limite labels/names/IDs como dimensões e não armazene env vars, comandos, logs ou trechos de healthcheck sem necessidade; esses campos podem revelar dados operacionais ou secretos. [3] [11]

## Referências

Consultadas em 2026-12-20. As páginas consultadas não exibem data de publicação individual; quando disponível, a documentação ou versão aparece no título/conteúdo.

[1]: https://docs.docker.com/reference/api/engine/version/v1.47.yaml "Docker Engine API v1.47 OpenAPI specification"
[2]: https://docs.docker.com/reference/api/engine/version/v1.57/operations/ContainerStats/ "Docker Engine API 1.57: Get container stats based on resource usage"
[3]: https://docs.docker.com/engine/security/protect-access/ "Docker Docs: Protect the Docker daemon socket"
[4]: https://www.zabbix.com/integrations/docker "Zabbix: Docker integration and official agent 2 template, version 8.0"
[5]: https://docs.docker.com/reference/dockerfile/#healthcheck "Dockerfile reference: HEALTHCHECK"
[6]: https://docs.docker.com/engine/containers/runmetrics/ "Docker Engine: Runtime metrics and control groups"
[7]: https://docs.docker.com/engine/containers/resource_constraints/ "Docker Engine: Resource constraints"
[8]: https://docs.docker.com/reference/api/engine/version/v1.57/operations/SystemDataUsage/ "Docker Engine API 1.57: Get data usage information"
[9]: https://docs.docker.com/engine/logging/configure/ "Docker Engine: Configure logging drivers"
[10]: https://docs.docker.com/reference/api/engine/version/v1.57/operations/SystemEvents/ "Docker Engine API 1.57: Monitor events"
[11]: https://docs.docker.com/engine/security/ "Docker Engine security"
