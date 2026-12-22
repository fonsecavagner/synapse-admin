# Checks Kubernetes prioritários para agente Go

Um agente Go de baixo overhead deve usar a API Kubernetes para estado declarativo e watches com cache local; consultar Metrics API somente para CPU/memória recentes. Essa API não substitui histórico de métricas, saúde de host nem observabilidade completa. O template oficial Zabbix exemplifica coleta HTTP da API e kube-state-metrics (KSM), com filtros em clusters grandes. [1] [2] [3]

| Prioridade | Sinal | Método | Risco / ressalva |
|---|---|---|---|
| P0 | API server pronto | `GET /readyz` via HTTPS; `/livez` opcional. Verificar status HTTP. | `/healthz` está deprecated. Evite `?verbose` em polling. Um endereço balanceado pode ocultar falha de réplica individual. [4] |
| P0 | Nodes | List/watch Node: `Ready`, `MemoryPressure`, `DiskPressure`, `PIDPressure`, `NetworkUnavailable`, `unschedulable`, `capacity` e `allocatable`. | Estado Node não mede toda utilização de host. Lease é heartbeat leve; `Ready` reflete estado publicado ao control plane. [5] |
| P0 | Pods | List/watch: condição `Ready`, fase, `containerStatuses`, `restartCount`, `lastState.terminated.reason` (incluindo `OOMKilled`) e `waiting.reason`; calcular delta de reinícios. | Status pode atrasar se nó estiver desconectado. Readiness controla tráfego; falha de liveness/startup pode reiniciar contêiner. [6] [7] |
| P0 | Deployment, StatefulSet, DaemonSet | Comparar réplicas desejadas e prontas/disponíveis, condições e progresso do rollout; DaemonSet: agendados versus prontos nos nós elegíveis. | Tolerar rollout intencional/escala zero. StatefulSet aplica ordem de prontidão; DaemonSet cobre todos ou alguns nós. [8] [9] |
| P1 | PVC/PV | List/watch PVC e PV; sinalizar PVC `Pending` após período configurável e PV `Failed`/`Released`. | Provisionamento pode legitimamente demorar. Estado API não mede espaço livre real do volume/backend. [10] |
| P1 | Alocação e uso | Somar requests de pods agendados por nó e comparar a `allocatable`; quando disponível, comparar uso Metrics API com requests/limits e informar idade da amostra. | Requests orientam scheduler; limites são aplicados pelo kubelet/runtime/kernel. Uso acima do request não é falha por si só; Metrics API não provê disco, histórico ou throttling detalhado. [5] [11] |
| P1 | Eventos | Watch Events, priorizar `Warning`, agrupar por `reason` e objeto; resumir contagem/recência de `FailedScheduling`, `BackOff` e falhas de volume. | Events têm retenção limitada, são best-effort e mensagens/triggers mudam. Não são fonte de verdade nem log durável; não alertar por mensagem livre. [12] |

## Métricas, escopo e custo

Metrics API (`metrics.k8s.io`) fornece CPU e memória recentes de Pods/Nodes por metrics-server ou adaptador; a resposta inclui timestamp/janela. KSM gera métricas do estado dos objetos Kubernetes, não do consumo. KSM mantém snapshot do estado e os objetos removidos deixam de aparecer. Para histórico, métricas detalhadas de aplicação/host, disco/inodes, rede e componentes do control plane, use pipeline complementar; componentes expõem `/metrics` e kubelet expõe endpoints próprios. [2] [3] [13]

Um agente central pode cobrir API, workloads, Events e Metrics API sem executar em cada nó. Use agente host/DaemonSet quando precisar de dados locais ausentes na API, como filesystem/inodes, interfaces, runtime ou logs locais. Consultar kubelet remotamente também exige autorização e não torna API server fonte de telemetria host; DaemonSet é um padrão para funções node-local. [2] [14]

Para custo e cardinalidade: faça poucas listas por recurso/namespace e mantenha `watch` a partir do `resourceVersion`; em `410 Gone`, reliste e retome. A janela do histórico é limitada. Aplique seletores/escopo quando possível; evite polling curto, chamadas por objeto, respostas integrais e streams duplicados. Agregue por cluster/namespace/workload/reason; não use UID, Pod efêmero, mensagem de evento ou todos os labels como dimensões permanentes. Use allowlist de labels/annotations. Zabbix recomenda filtragem de namespace/métricas e allowlists KSM em clusters grandes. [1] [3] [15]

## Segurança

Use ServiceAccount dedicada, token projetado/rotativo e só permissões de leitura. Conceda `get/list/watch` apenas para Nodes e recursos usados; limite workloads, Pods, PVC/PV e Events a namespaces necessários. Conceda `metrics.k8s.io` Nodes/Pods apenas se consultado. `/readyz` requer `get` de URL não-recurso. Namespaced Role/RoleBinding limita namespace; Node/PV e endpoint de health necessitam regra cluster-scoped. Não permita `secrets`, `pods/exec`, `pods/log`, `create`, `update` ou `patch`. `resourceNames` com `list/watch` exige field selector de nome e normalmente não serve para varredura ampla. [16]

Valide TLS e CA do cluster; nunca desative verificação. Configure timeouts, limite de resposta/memória, concorrência e retries com backoff. Não colete/exporte Secrets, variáveis de ambiente nem labels/annotations irrestritos. Tokens curtos via TokenRequest/projeção rotacionam; tokens estáticos long-lived em Secrets são desaconselhados. [16] [17]

## Gaps

A documentação não define timeouts, intervalos, cardinalidade ou limiares universais; dimensione por escala e SLO. Cobertura/versões da Metrics API e RBAC variam conforme cluster/distribuição. Espaço livre efetivo do volume depende de CSI/backend ou coleta node-local.

## Referências

[1]: https://www.zabbix.com/integrations/kubernetes "Zabbix Kubernetes integration, template 8.0; consultado em 2026-12-20"
[2]: https://kubernetes.io/docs/concepts/cluster-administration/observability/ "Kubernetes Observability; consultado em 2026-12-20"
[3]: https://github.com/kubernetes/kube-state-metrics "kubernetes/kube-state-metrics README; consultado em 2026-12-20"
[4]: https://kubernetes.io/docs/reference/using-api/health-checks/ "Kubernetes API health endpoints; atualizado em 2026-07-03; consultado em 2026-12-20"
[5]: https://kubernetes.io/docs/reference/node/node-status/ "Kubernetes Node Status; atualizado em 2025-10-22; consultado em 2026-12-20"
[6]: https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/ "Kubernetes Pod API v1; consultado em 2026-12-20"
[7]: https://kubernetes.io/docs/concepts/workloads/pods/probes/ "Kubernetes probes; consultado em 2026-12-20"
[8]: https://kubernetes.io/docs/concepts/workloads/controllers/deployment/ "Kubernetes Deployments; consultado em 2026-12-20"
[9]: https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/ "Kubernetes StatefulSets; consultado em 2026-12-20"
[10]: https://kubernetes.io/docs/concepts/storage/persistent-volumes/ "Kubernetes Persistent Volumes; consultado em 2026-12-20"
[11]: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/ "Kubernetes resource management; consultado em 2026-12-20"
[12]: https://kubernetes.io/docs/reference/kubernetes-api/cluster-resources/event-v1/ "Kubernetes Event API v1; consultado em 2026-12-20"
[13]: https://kubernetes.io/docs/tasks/debug/debug-cluster/resource-metrics-pipeline/ "Kubernetes Resource Metrics Pipeline; atualizado em 2026-07-01; consultado em 2026-12-20"
[14]: https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/ "Kubernetes DaemonSet; consultado em 2026-12-20"
[15]: https://github.com/kubernetes/kube-state-metrics/blob/main/docs/README.md "kube-state-metrics metrics documentation; consultado em 2026-12-20"
[16]: https://kubernetes.io/docs/reference/access-authn-authz/rbac/ "Kubernetes RBAC; consultado em 2026-12-20"
[17]: https://kubernetes.io/docs/concepts/security/service-accounts/ "Kubernetes Service Accounts; consultado em 2026-12-20"

Data de corte: 2026-12-20.