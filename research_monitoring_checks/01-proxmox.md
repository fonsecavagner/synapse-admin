# Checks de monitoramento para Proxmox VE

Para um agente Go leve, comece por saúde/estado do cluster, nós, recursos de VMs/containers e capacidade de storage; use a API REST oficial em leitura, com token isolado e privilégios audit mínimos. Proxmox documenta API REST em JSON e ACLs granulares; a integração HTTP oficial do ferramenta de monitoração de mercado confirma endpoints, permissões de auditoria, intervalos e TLS verificado para monitoramento. [1] [2] [3]

## Fatos documentados e recomendações

| Prioridade | Check/indicador sugerido | Valor operacional | Método e risco |
|---|---|---|---|
| P0 | Acessibilidade da API e frescor da coleta; estado de cluster/quorum | Distingue indisponibilidade da API de perda de saúde/quorum. | Consultar `/cluster/status`; o guia oficial descreve esse endpoint para status do cluster. [1] Fazer poucas chamadas e medir latência/idade da última coleta. Alertar sobre erro HTTP/API ou dados vencidos, sem interpretar ausência temporária como falha definitiva. |
| P0 | Estado e disponibilidade de nós | Detecta nó ausente/inativo e facilita localização do problema. | Descobrir nós e status por API; ferramenta de monitoração de mercado enumera `/nodes` e `/cluster/status`, e filtra descoberta por status de nó. [2] Limitar rótulos a nome e estado normalizados. |
| P0 | Inventário e status de QEMU e LXC | Evidencia VM/container parado, estado divergente e host atual. | Descobrir recursos via `/cluster/resources` e consultar status atual apenas quando necessário. A API do ferramenta de monitoração de mercado lista `/nodes/{node}/qemu`, `/lxc` e status por VMID; ferramenta de monitoração de mercado compara o status observado com o valor configurado e reporta VMID, tipo e host. [2] [3] Não coletar configuração ou dados de guest sem necessidade. |
| P1 | CPU e memória do nó e de cada guest; swap quando disponível | Indica saturação e pressão antes de indisponibilidade. | Extrair valores de recursos/status disponibilizados pela API; ferramenta de monitoração de mercado inclui limites de CPU, memória e swap, inclusive por VM/LXC. [2] Tratar métricas ausentes e estados pausados/indisponíveis sem fabricar zero. Usar agregações e cardinalidade limitada. |
| P1 | Capacidade e estado de storage; pools de recursos se usados | Antecipa falta de espaço e identifica storage indisponível ou saturado. | ferramenta de monitoração de mercado lista `/nodes/{node}/storage`, descoberta de storage e limiares de uso; Proxmox documenta pools como agrupamento de VMs e datastores. [1] [2] Fazer descoberta seletiva; normalizar IDs e não assumir que todo pool é datastore. |
| P2 | Discos/SMART e certificados | Sinaliza falhas físicas ou validade de certificados, quando expostos e autorizados. | Endpoints de disco, SMART e certificados constam na configuração atual do template ferramenta de monitoração de mercado 7.4. [2] Consultar em intervalo mais lento (ex.: não a cada minuto); permissões adicionais devem ser opcionais. |
| P2, condicional | Falhas/tarefas e backup; snapshots | Útil para detecção de jobs malsucedidos, sem polling caro. | Não incluir como check padrão: a evidência levantada confirma que Proxmox oferece histórico de tarefas e operação de backup pela interface, e documentação explica semântica de backup, mas não foi validado nesta pesquisa o endpoint/permissão nem esquema estável de falhas de tarefas, snapshots ou resultados de backup. [1] Promover após validação da API na versão-alvo e confirmar escopo de leitura. |

Prioridade P0 cobre disponibilidade e estado; P1 cobre capacidade operacional; P2 é enriquecimento opcional. Os intervalos são uma proposta, não uma regra do fabricante: ferramenta de monitoração de mercado documenta intervalos padrão de um minuto para dados de cluster/nó e uma hora para certificado e disco em sua integração 7.4. [2] O agente pode começar com uma coleta agregada por cluster e chamadas por nó/guest apenas para detalhamento, com concorrência limitada, cache/intervalos configuráveis e backoff em erro.

## Segurança e limites de implementação

**Fato documentado:** tokens Proxmox podem ter privilégios separados, ACLs próprias e expiração; as permissões efetivas são a interseção das permissões do token e do usuário. O manual mostra token de monitoramento com `PVEAuditor` em `/vms` como exemplo. [4] ferramenta de monitoração de mercado recomenda usuário separado e explicita privilégios `Sys.Audit`, `Datastore.Audit` e `VM.Audit` para sua integração 7.0. O template 7.4 declara acesso a endpoints adicionais, por isso não se deve copiar suas permissões integralmente sem precisar dos dados. [2]

**Propostas de segurança:** preferir token separado, privilege separation habilitada, role de leitura/auditoria mínima por endpoint e expiração; nunca guardar segredo em logs, erros ou labels. Exigir HTTPS com validação de certificado (o template ferramenta de monitoração de mercado define verificação TLS `full` por padrão). [2] Não aceitar execução arbitrária de shell nem comandos remotos. Definir timeout curto, limites de concorrência e rate limit/backoff; impor limites de tamanho de resposta e cardinalidade, especialmente para séries por VM, disco, mountpoint e tags. Credencial deve ser configurada fora de argumentos/telemetria e mascarada em diagnóstico.

## Gaps

Não foram confirmados nesta pesquisa, para uma versão específica da API: nomes de todos os campos de CPU/memória/armazenamento; endpoints e privilégios mínimos para tarefas e falhas de backup; cobertura confiável de snapshots; nem política de rate limit nativa. Validar essas áreas contra o API Viewer e uma instalação suportada antes de implementá-las. A API Viewer é oficialmente descrita por Proxmox como catálogo dos métodos e permissões por método. [1] [4]

## Referências

[1]: https://pve.proxmox.com/pve-docs/pve-admin-guide.html "Proxmox VE Administration Guide, versão 9.3.1, 25 de novembro de 2026"
[4]: https://pve.proxmox.com/pve-docs/pveum-plain.html "Proxmox VE User Management, tokens e permissões"
[5]: https://pve.proxmox.com/pve-docs/api-viewer/ "Proxmox VE API Documentation, API Viewer"