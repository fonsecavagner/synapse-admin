# Monitoramento de LXC no Synapse

Para monitorar LXC com baixo custo, priorize um check local restrito no host, que enumere containers com `lxc-ls` e consulte estado, PID, IP e estatísticas com `lxc-info`; complemente com leituras somente de métricas permitidas em cgroups. As fontes oficiais consultadas não documentam um serviço de monitoramento pronto e específico para LXC no ferramenta de monitoração de mercado: seu agente é Linux genérico e admite checks locais definidos pelo operador. Portanto, distinguir “monitoramento de LXC” de métricas genéricas de host/processo/cgroup é essencial. [1] [2] [3]

## Prioridade e método recomendado

| Prioridade | Valor e verificação | Método e risco |
|---|---|---|
| 1 — saúde/estado | Inventário de containers e desvio do estado esperado; alerta para parado, congelado ou ausente. | `lxc-ls --fancy` lista nome, estado e endereços; `lxc-info -n NOME -s -p -i -S -H` informa estado, PID, IPs e estatísticas em formato não humanizado. Verificar opções disponíveis na versão instalada. Executar com usuário de monitoramento autorizado apenas a consultar os containers; não permitir opções livres fornecidas pelo usuário. [1] [2] |
| 2 — recursos e limites | Tendência/alerta de CPU, memória, número de processos e I/O, mais comparação com limites configurados. | Ler arquivos do cgroup associado a cada container; em cgroup v2, usar contadores/límites disponíveis no nó (por exemplo `cpu.stat`, `memory.current`/`memory.max`, `pids.current`/`pids.max` e `io.stat`/`io.max`). Verificar montagem, controladores habilitados e caminho antes de assumir métricas. A configuração LXC usa `lxc.cgroup2.*` para hierarquia unificada e `lxc.cgroup.*` para legado; uma configuração é ignorada quando incompatível com a hierarquia do host. [3] |
| 3 — rede | Detecção de interface/IP ausente e contadores de tráfego/erros por container. | Usar `lxc-info --ips` para endereço e coletar contadores da interface/`ifindex` do host associada ao container; mapear veth de forma controlada. `lxc-info` também permite consultar uma chave de configuração, mas endereços/config não substituem contadores de rede. Evitar executar comandos dentro do namespace. [1] [3] |
| 4 — filesystem e quota | Espaço/inodes do filesystem do rootfs e eventual cota; alerta de capacidade e erro de leitura. | Monitorar filesystem/mount do host que contém o rootfs e, quando aplicável, quota nativa do backend/filesystem. `lxc-info -S` expõe estatísticas, mas a documentação consultada não o estabelece como medidor universal de uso/quota de filesystem. Confirmar suporte conforme driver de armazenamento e versão. [1] |
| 5 — eventos e diagnóstico | Transições de estado e correlação de falhas. | `lxc-monitor -n REGEX` acompanha eventos de estado; para coleta contínua, gerenciar como serviço e reconectar após reinício. Usar logs do host/LXC com retenção e filtragem. Não enviar conteúdo integral de logs por padrão. [4] |

O check local do ferramenta de monitoração de mercado pode emitir linhas de estado e métricas (`0` OK, `1` WARN, `2` CRIT, `3` UNKNOWN), descobertas como serviços; isso é mecanismo customizável, não evidência de integração LXC nativa. [5] Outra plataforma pode monitorar host/processos/cgroups sem reconhecer o ciclo de vida do LXC; essa cobertura não equivale a suporte específico.

## Segurança, versões e lacunas

Executar o coletor no host com privilégio mínimo. Se a instalação de LXC exigir permissões elevadas para certas consultas, expor somente um wrapper fixo, com nomes validados, subcomandos permitidos e saída estruturada; nunca aceitar shell arbitrário, `lxc-attach`, escrita em cgroups ou comandos mutáveis de configuração. Definir timeout curto, limite de saída e falha explícita em dado ausente. Não coletar variáveis de ambiente, configuração completa, credenciais ou logs irrestritos. Não acessar namespace nem filesystem interno além do estritamente necessário.

A disponibilidade e nomenclatura de arquivos dependem de kernel, cgroup v1/v2, controladores ativos, versão do LXC, caminho de containers e backend de armazenamento. Testar em cada distribuição; não assumir que nomes `/var/lib/lxc` ou métricas de memória de kernel são universais. O manual `lxc-info` avisa que memória de kernel pode aparecer como zero quando não há limite configurado. [1]

**Gaps:** a documentação oficial do ferramenta de monitoração de mercado consultada descreve extensibilidade Linux/local checks, mas não compara LXC com LXD/Incus nem declara detector LXC nativo. Não foi verificada aqui documentação oficial equivalente de ferramenta de monitoração de mercado, ferramenta de monitoração de mercado ou ferramenta de monitoração de mercado; a conclusão comparativa entre ferramentas limita-se ao ferramenta de monitoração de mercado. Os manuais upstream consultados para comandos LXC indicam atualização em 2021; confira a versão instalada e seus manuais. Escopo exclui LXD/Incus e o driver LXC do libvirt.

## Referências

[1]: https://linuxcontainers.org/lxc/manpages/man1/lxc-info.1.html "LXC lxc-info, manual de 2021-06-03"
[2]: https://linuxcontainers.org/lxc/manpages/man1/lxc-ls.1.html "LXC lxc-ls, manual de 2021-06-03"
[3]: https://linuxcontainers.org/lxc/manpages/man5/lxc.container.conf.5.html "LXC container configuration, cgroups e rede"
[4]: https://linuxcontainers.org/lxc/manpages/man1/lxc-monitor.1.html "LXC lxc-monitor, manual de 2021-06-03"

Documentação dinâmica consultada em 2026-12-20. Os manuais upstream de LXC exibem data de atualização 2021-06-03; a documentação ferramenta de monitoração de mercado aponta para a versão latest 2.5 no momento da consulta.
