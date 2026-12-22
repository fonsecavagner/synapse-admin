# Auditoria de monitoração, telemetria e agentes

**Escopo e método.** Leitura estática, sem acesso a banco e sem executar/alterar o sistema; revisão de `monitoring_ui.py`, `monitoring_notifications.py`, `telemetry.py`, `monitoring_host_tags.py`, `agent_api.py` e `synapse-agent/**`. Comparação com documentação primária pública consultada em 20/12/2026. Prioridades expressam risco técnico e operacional, não vulnerabilidades confirmadas por teste de exploração. Linhas abaixo referem-se ao checkout inspecionado.

## Síntese executiva

A implementação tem controles incomuns para solução própria: pareamento individual, criptografia/autenticação mútua, assinatura de resposta, proteção antirreplay, TLS obrigatório para transporte do agente, opt-in remoto para plugins, checks declarativos com allowlist DNS/IP e limites de execução, tags e dashboards editáveis, regras de notificação com dependências/janela/flapping. Não encontrei caminho evidente de SSRF arbitrário no check declarativo: endereços privados são recusados, DNS revalidado por execução e conexão feita ao IP validado. Riscos prioritários estão na confiança elevada depositada em plugin remoto executável (RCE por desenho, mitigada por assinatura/opt-in, mas sem sandbox), no custo variável de ingestão/telemetria e na escalabilidade limitada do serviço monolítico de agente. Para 400+ hosts a escala pode ser viável em baixa cardinalidade, porém não há evidência de benchmark, fila durável distribuída, proxies de coleta ou modelo explícito de capacidade.

## Achados priorizados

### P1 — Plugins de monitoração são execução arbitrária no endpoint, sem isolamento de segurança

**Evidência:** `synapse-agent/internal/collector/plugins.go:148-164,169-189,244-289` sincroniza plugin entregue pelo servidor, confirma hash e o executa; `plugins.go:106-145` também executa programas locais. O processo recebe timeout e saída limitada a 1 MiB (`plugins.go:33-66`), e a execução remota exige `AllowRemotePlugins` (`cmd/synapse-agent/main.go:108-110,185-193`, `plugins.go:151-153`). README declara verificação Ed25519/SHA-256 e opt-in em `synapse-agent/README.md:77-83`. Mas processo filho herda os privilégios do serviço; timeout/output cap não limitam acesso a arquivos, rede, credenciais, CPU/memória antes do limite nem persistência. Checks embarcados também executam scripts (`builtin_runner.go`, README:14-18). O caminho reduz risco de adulteração no trânsito, mas a assinatura prova origem/autorização criptográfica, não segurança do código.

**Impacto:** comprometimento de qualquer host habilitado se uma conta/fluxo com permissão de gestão de plugin for abusado ou chave de assinatura comprometida; impacto potencial máximo nos privilégios do agente (frequentemente administrador/root). **Prioridade P1** (pode elevar a P0 em ambientes onde agente roda privilegiado e plugins remotos estejam amplamente habilitados).

**Mitigação:** sandbox por SO (usuário dedicado sem privilégios, seccomp/AppArmor/SELinux, Windows Job Object/AppContainer quando factível), negar acesso de rede por padrão, diretórios temporários e capabilities mínimos; separar assinatura de release da assinatura de plugin, exigir aprovação dupla, trilha de auditoria/rollback e política por host/grupo; assinar manifesto incluindo versão, interpreter, hash e expiração; desativar execução remota por default (já é o padrão) e medir inventário de hosts opt-in.

### P1 — Ingestão síncrona e gravação de telemetria no request criam risco de saturação/latência

**Evidência:** `agent_api.py:37-45` limita payload a 2 MiB, conexões a 32 workers e alertas externos a 8 workers; `:80-123` usa `ThreadingHTTPServer` e semáforo com rejeição 503. `:487-520` chama `ingest_encrypted_telemetry` e grava processamento antes da resposta, fazendo alertas apenas depois de commit. O rate limit por IP aceita até 300 ingestões/minuto (`:38-41,487-490`), portanto por desenho não limita picos de hosts legítimos nem cardinalidade/complexidade interna. `telemetry.py:2656` é o ponto de ingestão; retenção configurável em `:743-765` e poda em `:3269+`. Não foi possível provar índices/custo de todas as queries da ingestão a partir de linhas isoladas.

**Impacto:** 400 hosts com intervalo mínimo de 30 s equivalem a ~13,3 ingestões/s em média; sincronização/retry pode concentrar picos, além de payloads até 2 MiB. Contenção pode causar 503, atraso de checks e perda de alarmes externos (quando slots de alerta esgotam, `agent_api.py:196-200` apenas registra aviso e abandona dispatch). **Prioridade P1.**

**Mitigação:** capacity test com cardinalidade real (métricas/serviços/SNMP/plugins) e picos; filas duráveis com outbox/worker e retry idempotente para alertas; backpressure/retry-after e orçamento por agente/cliente; limites de objetos/arrays e bytes após descriptografia; telemetria interna de latência, conexões, rejeições, backlog e falhas de delivery. Manter jitter já aplicado pelo agente (`README.md:13`) e avaliar intervalos configuráveis por classe de host.

### P2 — Agente único concentra SNMP e scripts de uma frota; coleta de plugin é serial

**Evidência:** `synapse-agent/internal/collector/plugins.go:114-145` percorre plugins locais em série; remotos também são executados em loop (`:169-291`), cada qual até 30 s (`:260-264`). Checks declarativos têm máximo de 16 e concorrência 8 (`declarative_checks.go:19-25,170-205`). `agent_api.py:43-45` tem limites estáticos de 32 requests/8 workers de alerta. Agente oferece jitter, cache dos checks (`README.md:13-18`, `plugins.go:244-255`) e limites por processo; não vi arquitetura de relay/proxy de coleta server-side com HA/particionamento. `telemetry.py:1172-1185` faz cache de consultas de dashboard no refresh; UI inclui fragmentos e intervalos de atualização (`monitoring_ui.py:1172+`, `:2075-2080`, `:2117-2121`).

**Impacto:** aumento de atraso por host com muitos plugins/dispositivos lentos; um collector SNMP vira domínio de falha para os seus alvos; não se pode inferir limite de hosts sem benchmark, número de séries e perfil de polling. **Prioridade P2.**

**Mitigação:** testes de carga em 400/1.000/5.000 hosts; distribuir dispositivos SNMP entre collectors e identificar limites/alertas de saturação; paralelismo de plugins com pool limitado e timeout global/ciclo; fila local persistente com limite de disco/replay/expiração; sharding/particionamento temporal de histórico e pool de conexões no backend. Jitter presente é ponto forte, mas não substitui teste.

### P2 — Configuração de retenção não equivale a política de downsampling/escala temporal

**Evidência:** `telemetry.py:743-765` configura dias de retenção; poda histórica é `prune_old_telemetry` em `:3269+`. UI expõe janelas até 365 dias (`monitoring_ui.py:124-133`) e painéis com consultas de histórico (`:1172-1185`, `:1225+`, `:1654+`). Há distinção útil entre latest/histórico e amostras SNMP atuais/históricas (p.ex. `telemetry.py:1933-2011`). No código revisto, não se identificou downsampling/rollups de longo prazo nem política de resolução graduada; é lacuna de capacidade a validar, não prova de ausência em todo o sistema.

**Impacto:** retenção longa e muitos itens por host podem elevar volume de armazenamento e consultas de gráficos, degradação gradual e custo de operação. **Prioridade P2.**

**Mitigação:** documentar volume previsto por host/item e SLO de gráficos; agregações 1m/5m/1h e retenção por resolução; particionar por tempo/cliente, índices nos caminhos medidos e job de housekeeping observável. Executar `EXPLAIN` e benchmarks em ambiente de teste (não neste checkout).

### P2 — Check declarativo limita SSRF de forma forte, mas reduz cobertura útil em redes privadas e precisa de validação de fronteiras

**Evidência favorável:** `declarative_checks.go:27-90` permite hostname DNS (não IP/URL), require allowlist exata, apenas DNS/TCP/TLS/HTTP GET/HEAD, timeout 1–10 s e path controlado. `:93-110` rejeita IPs não públicos; `:113-167` resolve novamente e disca IP validado, limita corpo a 1 KiB e não segue redirect. Concorrência e quantidade limitadas em `:19-25,170-205`. Isso mitiga SSRF para loopback, RFC1918, link-local e redirects.

**Impacto/lacuna:** monitoramento declarativo não alcança APIs/serviços privados, justamente comuns em redes monitoradas; precisa de política explícita de CIDRs/segmentos de destino confiáveis em vez de liberar indiscriminadamente. A resolução DNS retorna falha se qualquer IP for não público (`:98-101`), política conservadora que pode impedir domínios dual-stack/mistos. Não foi feito teste dinâmico de DNS rebinding. **Prioridade P2** (não classificado como vulnerabilidade demonstrada).

**Mitigação:** manter pinning de IP ao conectar e redirects desabilitados; permitir por administrador CIDRs internos específicos ou destino autorizado por interface/rede do collector, sem aceitar IP/URL arbitrário; testar rebinding, mixed A/AAAA e compatibilidade TLS SNI; registrar destino autorizado sem expor segredo.

### P2 — Serviço HTTP tem limites bons, mas proteção é por IP e não há quotas por identidade do agente

**Evidência:** HTTPS não é opcional para agente (`synapse-agent/cmd/synapse-agent/main.go:177-183`; `README.md:49-51`); API só aceita bind não-loopback com TLS (`agent_api.py:579-595`), corpo é limitado e timeout socket definido (`:37-43,353-372`), worker semáforo e rate limiter limitado em cardinalidade (`:48-77,80-123`). Criptografia/autenticação mútua do agente e antirreplay constam em `synapse-agent/README.md:8`; verificar implementação protocolar em `internal/crypto/protocol.go` e `internal/transport/client.go`. Limites por IP são sensíveis a NAT e não substituem rate limit por agente/UUID.

**Impacto:** NAT legítimo pode compartilhar o limite de 300 req/min; clientes distribuídos podem gerar churn no mapa de IPs e contornar quota lógica por agente, embora número de chaves esteja limitado. **Prioridade P2.**

**Mitigação:** quota após autenticação criptográfica por agent_uuid e tenant, além de limitação de rede; limites de headers/body e validação de Content-Length com testes de slowloris/chunked; métricas/alertas sobre 429/503, falha de assinatura e sequência repetida; proxy reverso confiável com IP de origem saneado.

### P3 — UX operacional tem boa amplitude, falta evidência de visão de capacidade/SLO e governança em massa

**Existente, confirmado no código:** dashboard customizável/rotação/tela cheia (`monitoring_ui.py:2083-2176`), histórico, estados e logs (`:1737-1779`), tags host normalizadas e persistidas (`monitoring_host_tags.py:8-33`), descoberta de itens (`telemetry.py` e imports UI `monitoring_ui.py:68-89`), SNMP e perfis MIB (imports `:80-103`), regras de alerta com escopos host/item/SNMP, limites, janelas, flapping e dependências (`monitoring_notifications.py:36-37,121-169,213-265`), reconhecimento de evento de segurança (`monitoring_ui.py:58`). Isso dá boa personalização para uso operacional.

**Lacunas competitivas a validar:** um console de top-N por latência/atraso de coleta e quota, manutenção escalonada com calendários/fusos/recorrência, silenciamento com expiração e trilha, escalonamento/escalas on-call, bulk discovery/aprovação de serviços, vista de dependências/topologia, SLA/availability e automação/remediação. Não confundir funcionalidades ausentes do recorte com ausentes em todo produto. **Prioridade P3.**

**Mitigação:** priorizar tela “saúde do sistema de monitoração” (last-seen, atraso de ingestão, tempo de ciclo, collector saturado, backlog de notificações, retenção/storage) e operações em lote auditáveis; explicitar severidade/ack/owner/expiração e histórico de mudanças.

## Comparação com produtos — capacidades publicadas, não equivalência de edição/licença

- **Checkmk:** descoberta de serviços automatiza detecção, separa “o que” monitorar de limiares/regras e mantém lista atualizada; permite descoberta em lote e tratar serviços novos/desaparecidos. É uma referência clara para evoluir a descoberta Synapse, que já possui catálogo de itens descobertos, mas o trecho auditado não demonstra aprovação/reconciliação de descoberta equivalente. Fonte oficial: https://docs.checkmk.com/latest/en/wato_services.html
- **Zabbix:** proxy coleta e armazena dados localmente, envia ao servidor, distribui carga de CPU/I/O e atende redes remotas; proxy é opcional e tem database próprio. Synapse tem agente push e spool (confirmado por `synapse-agent/internal/spool/`), mas não se verificou proxy escalável de polling/buffer configurável por local. Fonte oficial: https://www.zabbix.com/documentation/current/en/manual/concepts/proxy
- **Nagios Core:** plugin extensível, status e performance data, notificações/dependências/flap detection, checks paralelos e redundância são capacidades divulgadas; também explicita que reporting/dashboards avançados estão em Nagios XI. Synapse já implementa plugins e dados de desempenho, notificações e flapping/dependencies; validar visualização operacional e escalonamento. Fonte oficial: https://www.nagios.org/projects/nagios-core/features/
- **PRTG:** remote probes distribuem monitoramento por local/rede e carga, puxam configuração do core, seguem monitorando e armazenam buffer local durante desconexão; a documentação especifica aprovação manual do probe, TLS e limite do buffer RAM para classic remote probes. Synapse tem identidade/pareamento seguro e spool de agente, mas a equivalência quanto a buffer durável, operação de probes, HA e recuperação precisa de teste/código mais focado. Fonte oficial: https://www.paessler.com/manuals/prtg/remote_probes_and_multiple_probes

## Pontos fortes

1. Boas bases criptográficas do agente descritas e integradas ao fluxo; segredo de pareamento não é logado (`agent_api.py:477-481`); revogação/geração de chave está presente (`telemetry.py:2014-2058`).
2. Controles explícitos de limite no endpoint, timeout, workers e respostas sem cache; TLS no bind de rede.
3. Plugin remoto é opt-in no agente e autenticado, com hash, tamanho de conteúdo, timeout, saída máxima e diretório restrito.
4. Checks declarativos tratam risco SSRF de modo conservador com allowlist, DNS e IP verificados, limite de protocolo/corpo e ausência de redirect.
5. UX já inclui dashboard por cliente, widgets/gráficos, SNMP, descoberta de itens, tags e regras de notificação relativamente sofisticadas.

## Roadmap curto

**0–30 dias:** revisar privilégios reais do serviço agente e inventariar `AllowRemotePlugins`; adicionar quotas pós-autenticação e métricas de rejeições/atraso; validar consultas/índices de latest/history e definir teste de carga reproduzível para 400 hosts com plugins/SNMP reais.

**30–60 dias:** colocar alertas numa outbox durável; adicionar backpressure e replay idempotente; limitar duração total/custo de um ciclo de coleta e implementar concorrência limitada de plugins; provar funcionamento do spool em queda prolongada, limites de disco e recuperação.

**60–90 dias:** política segura de downsampling/retention e particionamento guiada por teste; investir em proxy/collector distribuído e HA apenas após dados de benchmark; UX de saúde da monitoração, descoberta/aprovação em lote, silenciamento/maintenance com expiração e escalonamento.

## Fontes oficiais verificadas

1. Checkmk, “Understanding and configuring services” (documentação atual, incluindo bulk discovery): https://docs.checkmk.com/latest/en/wato_services.html — aberta via fetch.
2. Zabbix, “Proxy” (buffer local, redução de carga, proxy remoto/processos): https://www.zabbix.com/documentation/current/en/manual/concepts/proxy — aberta via fetch.
3. Nagios Core, “Features” (plugins, alerting, paralelismo, redundância, reporting): https://www.nagios.org/projects/nagios-core/features/ — aberta via fetch.
4. Paessler PRTG Manual, “Remote Probes and Multiple Probes” (distribuição, buffer, TLS, aprovação): https://www.paessler.com/manuals/prtg/remote_probes_and_multiple_probes — aberta via fetch.

## Gaps de pesquisa e limitações

- Auditoria estática; não foram executados testes, carga, fuzzing, threat modeling formal, testes de DNS rebinding nem inspeção de deployment/proxy/reverse proxy/ACL.
- Sem benchmark, não há como prometer ou negar capacidade para 400 hosts: taxa de ingestão estimada acima assume todos em intervalo de 30 s e não considera volume real nem replicação.
- Limites de históricos/índices e comportamento completo de `telemetry.py`/todos os caminhos de UI requerem avaliação do esquema/runtime em ambiente de teste; banco foi deliberadamente não acessado.
- A pesquisa comparativa consultou uma fonte primária por produto e compara capacidades publicadas; cobertura pode variar por versão, edição e licença. PRTG/Checkmk têm produtos comerciais e a página Nagios Core destaca diferenciação de XI.
- Não foi auditado em profundidade atendimento/chamados, CRM/finanças ou núcleo de autenticação, conforme solicitado.
