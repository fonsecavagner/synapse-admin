# Auditoria consolidada e roadmap de melhorias e competitividade — Synapse

**Data:** 20 de dezembro de 2026  
**Base:** consolidação das seis notas de auditoria fornecidas; nenhuma nova pesquisa ou inspeção foi realizada para este relatório.  
**Escopo:** segurança e núcleo, monitoração/telemetria/agentes, chamados, ativos/RMM, CRM/financeiro/relatórios e UX/performance Streamlit.

## Resumo executivo

O Synapse apresenta um conjunto funcional integrado voltado sobretudo a operação técnica: monitoração com agente e SNMP, inventário básico, atendimento interno, CRM leve, propostas e rotinas financeiras gerenciais. Há controles confirmados relevantes — MFA padrão, hashing robusto de senhas, tokens de sessão armazenados como hash, escopo por cliente em vários fluxos, onboarding criptográfico de agentes, proteção conservadora contra SSRF nos checks declarativos, armazenamento privado de anexos e valores financeiros em centavos.

Não há achado P0 demonstrado nas notas. Os riscos mais urgentes são lacunas de autorização em leituras e mutações de ativos/CRM/propostas (P1 no caso das leituras de CRM/propostas; P2 em mutações de ativos), SLA de chamados sem ciclo operacional confiável, ingestão síncrona de telemetria, execução de plugins sem sandbox e custos de renderização/consultas. O roadmap deve começar por fechar autorização e limitar o impacto de execução remota, instrumentar desempenho e corrigir semântica de SLA/financeiro antes de ampliar capacidade ou prometer equivalência a plataformas RMM/ITSM/ERP.

Competitividade: **boa como plataforma operacional integrada e enxuta para monitoramento + service desk interno/operado por equipe técnica, CRM leve e financeiro administrativo**. **Não há evidência suficiente para classificá-la como RMM completo, ITSM/ESM omnichannel com portal e SLA empresarial, nem ERP/contabilidade fiscal.** Essa conclusão descreve o checkout auditado, não uma avaliação de todo produto comercial, implantação ou desempenho em produção.

## Como ler prioridades e evidência

- **P0:** crítico, exige contenção imediata. **Nenhum P0 foi confirmado** pelas notas.
- **P1:** alto impacto; priorizar correção ou mitigação imediata, antes de ampliar exposição.
- **P2:** risco moderado ou lacuna operacional importante; programar para até 30 dias, antecipando quando houver exposição real.
- **P3:** melhoria de baixo risco/valor evolutivo; planejar até 90 dias.
- **Horizontes:** **imediato** = triagem/mitigação inicial e desenho, idealmente 0–7 dias; **30d** = entrega prioritária em até 30 dias; **90d** = evolução em até 90 dias. Os horizontes são recomendações de planejamento, não cronogramas medidos.
- “Risco factual” significa que o comportamento foi observado estaticamente no trecho citado; impacto e exploração em produção ainda dependem de contexto. “Oportunidade” designa capacidade competitiva/experiência desejável, não defeito ou vulnerabilidade confirmada.

## Pontos fortes confirmados

### Segurança e integridade

- Senhas usam PBKDF2-HMAC-SHA256 com 600.000 iterações e comparação constante; sessões usam token aleatório com hash armazenado, validação de usuário ativo e cookies HttpOnly/SameSite (nota 01, `app.py:2107-2121,2436,3095-3099`; `session_cookie_gateway.py:28-43,67-96`). MFA TOTP é padrão salvo exceção explícita; códigos de recuperação são de uso único (nota 01, `app.py:3079-3086,3236-3262`; `mfa.py:18-49,57-84`).
- O escopo de clientes deriva IDs do banco, parametriza filtros e trata usuário inativo como sem escopo (nota 01, `client_scope.py:73-88,91-127,130-172`). Isso não substitui a revalidação em cada ação; há lacunas pontuais descritas abaixo.
- Backups de aplicação usam formato autenticado AES-GCM, arquivos privados, validação e restauração transacional, com dump de segurança prévio (nota 01, `backup_streaming.py:31-110`; `postgres_backup.py:85-96,129-159`). O escopo não equivale a backup integral de cluster nem prova restauração bem-sucedida.
- Agentes usam onboarding com token de uso único, chaves criptográficas, TLS exigido, revogação/rotação e antirreplay; API tem limites de corpo, workers e timeout (nota 02, `agent_api.py:37-123,353-372,555-595`; nota 04, `telemetry.py:1301-1378,2014-2247`).
- Checks declarativos restringem protocolo, allowlist, destino, DNS, redirects e tamanho do corpo, sem SSRF arbitrário evidente no caminho examinado (nota 02, `declarative_checks.go:27-167`).
- Chamados usam parâmetros SQL nos caminhos revistos, verificam escopo em operações relevantes, armazenam anexos em modo privado e deduplicam mensagens IMAP por caixa/Message-ID (nota 03, `app.py:5080-5098,5291-5296,5813-5832`; `ticket_attachments.py:62-124`; `ticket_worker.py:200-296`).
- No financeiro/CRM, valores monetários são mantidos em centavos, OFX tem limite em bytes e FITID, aceite de proposta usa token forte com hash, expiração e uso único; relatórios de monitoração filtram máquinas acessíveis (nota 05, `finance_integrations.py:13-20,47-82`; `proposals.py:367-423,426-500`; `monitoring_reports.py:71-104`).

### Produto e UX existentes

- Monitoração inclui dashboard personalizável, histórico, tags, descoberta de itens, SNMP, plugins, regras com janela/flapping/dependências e atualizações configuráveis (nota 02, `monitoring_ui.py:1172+,1737-1779,2083-2176`; `monitoring_notifications.py:36-37,121-169,213-265`).
- Chamados têm formulários/campos, modelos, ingestão por IMAP, notificações e relatório de tempo/CSV; retenção é opt-in e em lotes (nota 03, `ticket_customization.py:10-107`; `ticket_worker.py:200-339`; `app.py:6860-6882`).
- O núcleo Streamlit já usa fragments, forms, paginação de 100 chamados, estado de abas e cache local de consultas históricas (nota 06, `app.py:3595,5095-5098`; `monitoring_ui.py:3208-3210,1172-1184`).

## Roadmap priorizado consolidado

### Imediato — conter riscos de acesso e reduzir exposição operacional

| Prioridade | Tipo | Módulo | Achado e evidência | Ação executável / dependências e impacto |
|---|---|---|---|---|
| **P1** | Risco factual | CRM e propostas | Timeline de atividades consulta por ID da oportunidade sem revalidar escopo; detalhes/histórico/aceite de proposta reconsultam pelo ID sem filtro fresco de cliente. `crm.py:498-509`; `proposals.py:746-749`; fluxos de edição/envio também não validam escopo atual em todos os pontos (`proposals.py:319-328,372-396`). | Tornar predicado de tenant parte de toda leitura e mutação; validar cliente atual dentro do serviço/transação; cobrir escopo vazio, cliente removido, revogação de permissão e IDs fora da lista com testes. **Impacto:** confidencialidade comercial/dados pessoais. **Dependência:** confirmar política para leads sem cliente e centralizar helpers de autorização. |
| **P1** | Risco factual | Chamados | SLA é prazo corrido aproximado, materializado durante renderização; não cobre relógio de primeira resposta, calendários, pausa, escalada nem cumprimento confiável. `ticket_sla.py:1-7,23-58`; `app.py:5100-5115,5184-5204`. | Mitigar primeiro: explicitar rótulo “prazo estimado em horas corridas” e não tratar como SLA contratual cumprido. Especificar política por prioridade/cliente, calendário/fuso e estados start/pause/stop. **Dependência:** regra de negócio e worker idempotente; impacta relatórios e notificações. |
| **P1** | Risco factual | Monitoração/agentes | Plugins remotos executam código no host sem sandbox; opt-in, hash, assinatura, timeout e saída limitada não restringem privilégios, rede ou arquivos. `synapse-agent/internal/collector/plugins.go:148-189,244-289`; política local em `cmd/synapse-agent/main.go:108-110,185-193`. | Inventariar hosts com `AllowRemotePlugins`; suspender em hosts privilegiados/sensíveis até revisar. Reduzir privilégio do serviço, separar autorização de plugin, aprovar e auditar entregas. Planejar sandbox por SO e rede negada por padrão. **Impacto:** comprometimento do endpoint sob abuso de gestão/chave; pode elevar a crítico se agente privilegiado e plugin amplamente ativo. **Dependência:** inventário de implantação e modelo de assinatura/aprovação. |
| **P1** | Risco factual | Monitoração/performance | Fragmentos de visão geral, máquina e SNMP recarregam dados integrais; cartões da visão geral são materializados sem paginação/virtualização. `monitoring_ui.py:3328-3331,3552-3555,4009-4012`; `dashboard_components.py:634-639,956-1008`. | Instrumentar tempo/linhas/consultas por painel, compartilhar snapshot por ciclo e carregar detalhes sob demanda; testar com cardinalidade representativa. **Impacto:** latência e carga multiplicadas por usuários/refresh. **Dependência:** confirmar semântica de fragmentos e ciclo de cache. |
| **P1** | Risco factual | Chamados/performance | Cada rerun conta, pagina e revarre todos os tickets ativos para SLA, com updates por registro; pesquisa contém `LIKE '%termo%'`. `app.py:5065-5116` (detalhe em `5079-5082`). | Retirar varredura/update do caminho de renderização; mover vencimentos a worker ou consulta indexável e medir plano/índices. **Dependência:** alinhamento com novo modelo de SLA; evitar recalcular para cada sessão. |
| **P1** | Risco factual | Chamados/ingestão | Tenant de e-mail é inferido por `From`/domínio e regras de conteúdo sem verificação observada SPF/DKIM/DMARC ou lista autorizada. `ticket_email.py:52-79,136-173,321-334`. | Colocar mensagens não verificadas em triagem sem atribuição automática a tenant; validar remetente via provedor/autenticação e allowlist por cliente; registrar explicação da regra. **Impacto:** chamados atribuídos a tenant errado e potencial exposição entre clientes. **Dependência:** cabeçalhos/provedor de e-mail e regras atuais. |
| **P2** | Risco factual | Ativos/RMM | Ações de política de agente, SNMP e atualização não revalidam explicitamente proprietário/escopo no momento da gravação (`monitoring_ui.py:5337-5349,5430-5443,5474-5515,5361-5367,5380-5386`). Edição/exclusão de credencial por `access_id` não revalida associação ao cliente (`app.py:8210-8215,8225-8232`). | Revalidar permissão e `machine_id → client_id` dentro de cada mutação/transação, aplicar predicado de proprietário na escrita e testar mudança de escopo/estado obsoleto. **Impacto:** alteração de ativo/credencial fora do escopo em condições de concorrência/estado antigo. |
| **P2** | Risco factual | Financeiro/relatórios | Total de faturas soma todas não canceladas por vencimento, sem separar pagas/parciais/em aberto; pode ser interpretado como contas a receber. `app.py:4308-4313,4327`. | Renomear para valor nominal por vencimento enquanto não existir saldo; separar caixa realizado, nominal e saldo aberto após conciliações. **Dependência:** semântica de pagamentos parciais/status. |
| **P2** | Risco factual | Propostas | Aceite recebe e-mail autodeclarado sem vinculá-lo ao destinatário do token; link funciona como credencial bearer. `proposals.py:461-499`. | Exigir verificação do destinatário por código/OTP ou informar claramente identidade não verificada e restringir exposição; nunca denominar assinatura qualificada. **Dependência:** canal de envio e requisitos legais/contratuais. |

### Até 30 dias — corrigir confiabilidade, eficiência e governança

| Prioridade | Tipo | Módulo | Achado e evidência | Ação executável / dependências e impacto |
|---|---|---|---|---|
| **P1** | Risco factual | Monitoração/performance | Ingestão processa e grava telemetria sincronamente antes da resposta; limites são por IP, com fila/dispatch de alertas que pode abandonar delivery quando saturada. `agent_api.py:37-45,80-123,196-200,487-520`; ingestão em `telemetry.py:2656`. | Teste de carga em 400+ hosts, medir picos e latência; quotas após autenticação por agente/tenant, backpressure e retry-after; outbox durável/idempotente para alertas. **Impacto:** 503, demora e alarmes perdidos. **Dependência:** esquema/outbox, limites de payload após descriptografia e política de retry. Não afirmar capacidade sem benchmark. |
| **P2** | Risco factual | Chamados/performance | Página de ticket faz consultas adicionais por item para anexos/histórico/atividades e busca textual não indexada; relatório carrega intervalo para Pandas. `app.py:5223-5248,5755-5789,6860-6880`; DDL sem índice específico de fila em `app.py:1107`. | Eager-load/consultas em lote, índices compostos tenant/status/data e busca textual adequada, exportação paginada/streaming. Medir `EXPLAIN` e round-trips. **Dependência:** volume e mecanismo PostgreSQL efetivo. |
| **P2** | Risco factual | Anexos/tickets | Extensão limita tipos, mas inspeção de conteúdo ocorre só para imagens; aceita documentos e arquivos compactados, até 20 MiB/arquivo e 10 por envio. `ticket_attachments.py:12-59`; `app.py:5808-5843`. | Validar tipo real, limite agregado/quotas, quarentena e antimalware; servir como anexo e confirmar armazenamento fora da raiz pública. Coordenar retenção/backup dos blobs com banco. **Dependência:** serviço de varredura e ciclo de backup; arquivos já são privados (`ticket_attachments.py:62-124`). |
| **P2** | Risco factual | Financeiro/CRM | Importação OFX limita 10 MB, mas materializa transações e faz consultas/inserts em loop; sem limite de quantidade. `finance_integrations.py:47-82`; `app.py:4063-4093`. Auditoria de algumas alterações é posterior e separada da gravação (`app.py:3930-3935,4215-4249,4263-4269`). | Limitar transações/duração, prévia paginada, inserção/deduplicação em lote com chave/índice único e transação atômica; incluir auditoria na mesma transação quando possível. **Dependência:** confirmar constraint atual antes de afirmar defeito de unicidade. |
| **P2** | Risco factual | Segurança/core | Exceção de MFA administrativa sem salvaguarda visível; sessão especial de visualizador pode durar 365 dias sem idle timeout; backup exclui roles/ACL globais. `app.py:3079-3086,3111-3113,3146-3150`; `session_cookie_gateway.py:21,55-64,92-95`; `postgres_backup.py:85-95,129-134`. | Revisar exceções MFA e reautenticação/auditoria; reduzir duração de sessão e/ou exigir reautenticação; completar procedimento de recuperação com manifesto de roles/grants e teste em cluster isolado. **Dependência:** requisitos operacionais e privilégio mínimo. |
| **P2** | Risco factual | Segurança/core | Rate limit por IP/conta com atualização não comprovada como atômica sob concorrência e exposição a spraying distribuído. `app.py:2284-2300,2314-2337,3194-3198,3246-3249`. | Limitação atômica por identidade/IP confiável e proteção de borda; detectar spraying evitando lockout abusável. Confirmar confiança do proxy e comportamento de IP ausente. |
| **P2** | Risco factual | Ativos/RMM | Exclusão do cadastro remove vínculo/chaves por cascata, mas não desinstala agente do endpoint; não há tombstone para limpeza posterior. `app.py:7833-7838,7911-7924`; `telemetry.py:255-295,2680-2685`; uninstall é local em `synapse-agent/cmd/synapse-agent/main.go:49-52,88-90`. | Separar revogação/desativação da exclusão; manter tombstone e limpeza pendente, emitir desinstalação autenticada quando online ou instrução quando offline. **Impacto:** ruído e trabalho manual; não equivale a acesso remoto. |
| **P2** | Risco factual | UX/performance | Filtros da fila provocam rerun/consulta por edição, e página não reseta necessariamente ao mudar filtro. `app.py:5058-5064,5093-5098`. Atualizações manuais/navegação podem rerun integral (`app.py:3497-3556`; `monitoring_ui.py:3222-3225,4005-4007`). | Aplicar filtros via form, resetar página no callback, melhorar anterior/próxima; limitar rerun a fragmento onde compatível com a versão Streamlit. **Dependência:** testar estado de sessão e versão do framework. |
| **P2** | Risco factual | UX/acessibilidade | Drag/resize de widgets e marcador de mapa não têm interação equivalente por teclado; alguns controles são `div` sem foco semântico. `dashboard_components.py:714-735,776-953,1256-1315`. | Controles focáveis e semânticos, mover/redimensionar por teclado, foco visível e teste com leitor de tela. **Impacto:** barreira real para teclado/tecnologia assistiva. |
| **P2** | Risco factual | CRM/privacidade | Contatos/notas sem política visível de minimização/retenção; valores mensais dependem de checkbox, sem capacidade separada; PDFs operacionais podem reter dados em session state. `crm.py:28-50,72-103,154-196,503-507`; `app.py:3881-3883`; `monitoring_reports.py:373-405,489-539`; UI `702-743`. | Definir retenção/minimização e orientação para dados sensíveis; separar permissão de ver valores; perfis de PDF mínimos, expiração e auditoria de download. **Dependência:** política de privacidade e matriz de papéis. |
| **P2** | Oportunidade | Chamados | Código inspecionado tem canais manuais/IMAP, e-mail/Telegram, sem portal autenticado ou base de conhecimento observados; automação é pontual. `app.py:4971-5053`; `ticket_email.py:82-173`; `ticket_events.py:10-108`; `ticket_worker.py:200-296`. | Validar demanda de autoatendimento; se prioritário, portal isolado por tenant, KB com permissões e workflow com logs/retry antes de adicionar muitos canais. **Impacto:** menor dependência do operador, não correção de segurança per se. |
| **P2** | Oportunidade | Ativos/CRM/finanças | Inventário é cadastro + snapshot básico; CRM tem probabilidade livre por etapa e previsão com truncamento por oportunidade; relatórios de operação/comercial são limitados. `app.py:7540-7576,7601-7609`; `synapse-agent/internal/collector/hardware.go:18-19`; `crm.py:20-27,269-283`. | Definir fonte de verdade e reconciliação de ativos; trilha para overrides de pipeline; relatórios de aging/throughput e pipeline com filtros. Só investir em inventário de software/licenças ou CRM ampliado se demanda sustentar. |

### Até 90 dias — escala, capacidade diferenciadora e acabamento de UX

| Prioridade | Tipo | Módulo | Achado/oportunidade e evidência | Ação executável / dependências e impacto |
|---|---|---|---|---|
| **P2** | Risco/capacidade a validar | Monitoração | Plugins em série e retenção por dias, sem downsampling/rollup identificado no recorte; capacidade de frota não provada. `plugins.go:114-145,169-291`; `telemetry.py:743-765,3269+`; dashboards até 365 dias em `monitoring_ui.py:124-133`. | Após benchmark, definir SLOs, downsampling 1m/5m/1h, retenção por resolução, índices/particionamento e limites de ciclo; avaliar proxy/collector distribuído/HA somente quando dados justificarem. **Nota:** ausência de arquitetura no recorte não prova ausência em todo o sistema. |
| **P2** | Oportunidade | Monitoração | Governança de descoberta em lote, saúde do sistema, manutenção/silenciamento com expiração, on-call/escalonamento e dependências/topologia não foram demonstrados na área inspecionada. | Priorizar saúde da monitoração (last-seen, atraso, ciclo, saturação, backlog, retenção), discovery/aprovação auditável em lote e expiração de silenciamento. **Dependência:** instrumentação e necessidades dos operadores. |
| **P2** | Oportunidade | Chamados | Gestão de SLA, roteamento/automação, portal/KB e relatórios de aging, backlog, resposta, resolução e CSAT são lacunas competitivas possíveis, não obrigação de paridade total. | Depois de estabilizar modelo de SLA e worker, adicionar regras declarativas com replay/observabilidade e métricas úteis ao público-alvo; selecionar canais conforme demanda. |
| **P2** | Oportunidade | RMM | O checkout não mostra console/shell remoto, desktop remoto, implantação ampla de software, desinstalação remota ou descoberta corporativa/autoprovisionamento; monitoração não deve ser vendida como RMM completo. `telemetry.py:2755-2760`; notas 04, escopo inspecionado. | Decisão estratégica explícita: posicionar como monitoração/inventário leve ou desenhar RMM em projeto separado com autorização granular, consentimento/política, auditoria de sessão/comandos e gestão de segredos. |
| **P2** | Oportunidade | UX responsiva | Grade tem largura mínima 360 px e escala de texto pode reduzir até 12%; densidade/uso móvel não foi testada. `dashboard_components.py:658-660,982-1005`; `monitoring_ui.py:3222,3354-3369`. | Estabelecer mínimo legível e fallback móvel, testar 320/390/768/1280/1920 px, zoom 200%, teclado e leitor de tela; simplificar seleção de hosts e paginar alvos SNMP. |
| **P3** | Oportunidade | Financeiro | Checkout distingue rotina gerencial de emissão fiscal/cobrança; não é evidência de contabilidade/ERP fiscal. | Manter limite de produto claro. Evoluir saldo aberto, recebimento parcial e exportação/integração fiscal só com caso de negócio, requisitos e validação próprios. |
| **P3** | Risco factual | Chamados/retensão | Purga opt-in baseada em idade de criação pode excluir ticket com atividade recente; cascata afeta histórico/anexos. `ticket_retention.py:11-28,46-75`; execução diária `ticket_worker.py:317-339`. | Dry-run, aviso e relatório, retenção por fechamento/última atividade, legal hold e limpeza coordenada de blobs. |
| **P3** | Oportunidade | UX/navegação | Propostas ficam sob grupo CRM apesar de permissão própria; grids densos e estado de widgets podem confundir. `app.py:3477-3479,3529-3538`; `monitoring_ui.py:3226-3234,3491-3494`. | Testes de usabilidade e taxonomia comercial (“Comercial”/Propostas visível); reconciliar seleções quando inventário muda. |

## Comparação competitiva por módulo — escopo e leitura prudente

As comparações a seguir registram **capacidades publicadas/documentadas pelos fornecedores**, não testes diretos, equivalência de edição/plano nem prova de que uma função esteja habilitada em toda implantação. A evidência do Synapse se limita aos arquivos/linhas indicados nas notas.

### Monitoração e operações de endpoint

**Synapse confirmado:** agente autenticado, telemetria, SNMP, plugins opt-in, checks declarativos restritos, dashboards configuráveis e regras de notificação. O comparativo aponta oportunidades para descoberta/aprovação em lote (Checkmk), coleta distribuída/buffer por proxies (Zabbix), e avaliar escala/relatórios frente a Nagios Core e probes remotas PRTG [1–4].

**Posicionamento:** é uma base de monitoração operacional com agente, não RMM geral. Referências de categoria documentam onboarding em lote e papéis granulares em NinjaOne/ManageEngine/Tactical RMM, além de remoção coordenada e ações remotas [5–10]. Não se deve concluir que Synapse é equivalente a esses fluxos; o checkout não demonstra controle remoto interativo.

### Chamados e service desk

**Synapse confirmado:** operação de chamados interna, e-mail/IMAP, formulários/modelos e notificações; SLA observado é aproximado e não um motor contratual completo. Documentação de Jira Service Management, Freshdesk e Desk Manager descreve metas de SLA, automações, canais e portais/KB mais amplos [11–18].

**Posicionamento:** adequado a equipe que aceita atendimento mediado por operadores; a competitividade cai quando o requisito é autoatendimento, omnichannel ou conformidade de SLA com calendário e escalonamento. Priorizar SLA mensurável e isolamento tenant antes de ampliar canais.

### CRM, propostas e financeiro

**Synapse confirmado:** CRM de oportunidades/atividades, propostas versionadas e fluxo de aceite por link, lançamentos/importação OFX/conciliação e relatórios gerenciais. HubSpot/Zoho documentam controles mais granulares por objeto/registro e governança/auditoria; Odoo diferencia invoicing de accounting; Omie apresenta relatório específico de contas a receber em aberto [19–24].

**Posicionamento:** CRM leve e financeiro administrativo são escopo plausível. Antes de competir por governança comercial, corrigir revalidação de escopo e trilha; antes de anunciar posição financeira, separar valor nominal de saldo em aberto. Nada nas notas autoriza chamar o módulo de contabilidade ou sistema fiscal.

### UX e desempenho

O app já usa fragments/forms e paginação, mas as notas identificam cargas integrais repetidas, cards sem virtualização e limitações de teclado/responsividade. As recomendações de fragments/forms do Streamlit e as boas práticas de dashboards de Grafana/Datadog/ManageEngine dão suporte a atualização focada, resumo→detalhe e filtros hierárquicos [25–30]. São padrões de referência, não prova de inferioridade mensurada; não houve perfilamento ou teste em navegador.

## Dependências, sequência e impacto transversal

1. **Autorização antes de UX/escala:** centralizar autorização por recurso/tenant e reaplicá-la na leitura e dentro da transação de cada mutação. Isso reduz risco em CRM/propostas e ativos e estabelece uma base consistente para portal de clientes.
2. **Instrumentar antes de prometer capacidade:** medir taxa/picos de ingestão, consultas, renderização, armazenamento, fila de alertas e cardinalidade real. Sem isso não há base para afirmar que 400+ hosts são suportados ou escolher proxies/particionamento.
3. **SLA exige modelo antes de dashboards:** calendário, fuso, prioridade, relógios, pausas e política definem worker, alertas, relatórios e semântica de conformidade. Implementar painel primeiro perpetuaria números ambíguos.
4. **Outbox e idempotência são uma plataforma transversal:** úteis para alertas de monitoração, e-mail de chamados e notificações de SLA; requerem IDs de evento, estado de entrega, retry/backoff e deduplicação.
5. **Arquivos exigem governança conjunta:** varredura, autorização de download, backup/restauração e retenção precisam abranger anexos/blobs junto ao banco.
6. **Escopo de produto:** não iniciar controle remoto/RMM, contabilidade fiscal ou omnichannel amplo sem decisão de público-alvo, threat model, requisitos, capacidade operacional e plano de suporte.

## Limites da auditoria consolidada

Esta síntese herda os limites das notas e não representa revisão exaustiva do sistema. As análises foram estáticas; não houve banco, execução da aplicação, teste de restauração, pentest, fuzzing, perfilamento, benchmark, teste concorrente, avaliação de leitor de tela ou validação em produção. Não foram confirmados TLS/proxy/firewall, privilégios reais PostgreSQL, configuração de deploy, papéis/dados existentes, índices efetivos ou rotinas bem-sucedidas. O escopo de autorização por tenant foi revisto por caminhos e helpers, não em todas as rotas e consultas. Comparações usam documentação pública de fornecedores e podem variar conforme versão, edição, licença e configuração. Prioridades representam avaliação técnica/operacional sobre a evidência fornecida, e impactos condicionais não devem ser apresentados como exploração comprovada.

## References

[1] Checkmk, “Understanding and configuring services”. https://docs.checkmk.com/latest/en/wato_services.html  
[2] Zabbix, “Proxy”. https://www.zabbix.com/documentation/current/en/manual/concepts/proxy  
[3] Nagios, “Nagios Core Features”. https://www.nagios.org/projects/nagios-core/features/  
[4] Paessler PRTG Manual, “Remote Probes and Multiple Probes”. https://www.paessler.com/manuals/prtg/remote_probes_and_multiple_probes  
[5] Tactical RMM, “Tactical RMM User Roles and Permissions”. https://docs.tacticalrmm.com/functions/permissions/  
[6] Tactical RMM, “Tactical RMM API Access”. https://docs.tacticalrmm.com/functions/api/  
[7] NinjaOne, “NinjaOne Device Enrollment and Management Resource Catalog”. https://www.ninjaone.com/docs/endpoint-management/device-enrollment-management-resources/  
[8] ManageEngine Endpoint Central, “Agent Installation Methods”. https://www.manageengine.com/products/desktop-central/help/cloud/device-onboarding/agent-installation.html  
[9] NinjaOne, “NinjaOne Delete or Remove a Device”. https://www.ninjaone.com/docs/endpoint-management/delete-or-remove-a-device/  
[10] ManageEngine Endpoint Central, “User Roles and Permissions”. https://www.manageengine.com/products/desktop-central/help/configuring_desktop_central/user-roles-2.html  
[11] Atlassian Jira Service Management, “Create service level agreements to manage goals”. https://support.atlassian.com/jira-service-management-cloud/docs/create-service-level-agreements-slas/  
[12] Freshdesk, “Understanding SLA Policies”. https://support.freshdesk.com/support/solutions/articles/37626-understanding-sla-policies  
[13] Desk Manager, “Perguntas frequentes da Desk Manager”. https://www.deskmanager.com.br/perguntas-frequentes/  
[14] Atlassian Jira Service Management, “Set up flows to automate repetitive tasks”. https://support.atlassian.com/jira-service-management-cloud/docs/set-up-rules-to-automate-repetitive-tasks/  
[15] Freshdesk, “Freshdesk Ticketing Channels”. https://support.freshdesk.com/support/solutions/160647  
[16] Atlassian Jira Service Management, “Set up a knowledge base so customers can serve themselves”. https://support.atlassian.com/jira-service-management-cloud/docs/set-up-a-knowledge-base-so-customers-can-serve-themselves/  
[17] Freshdesk, “Freshdesk Support knowledge base and product documentation”. https://support.freshdesk.com/support/solutions  
[18] Atlassian Jira Service Management, “Jira Service Management Cloud documentation resources”. https://support.atlassian.com/jira-service-management-cloud/resources/  
[19] HubSpot, “HubSpot user permissions guide”. https://knowledge.hubspot.com/user-management/hubspot-user-permissions-guide  
[20] Zoho, “CRM Security Control”. https://help.zoho.com/portal/en/kb/crm/security-control  
[21] Zoho, “Zoho CRM Help”. https://www.zoho.com/crm/help/  
[22] Odoo, “Accounting and Invoicing”. https://www.odoo.com/documentation/20.0/applications/finance/accounting.html  
[23] Odoo, “CRM”. https://www.odoo.com/documentation/20.0/applications/sales/crm.html  
[24] Omie, “Relatórios: Finanças — Contas a Receber em Aberto”. https://ajuda.omie.com.br/pt-BR/articles/6846339-relatorios-financas-contas-a-receber-em-aberto  
[25] Streamlit, “Working with fragments”. https://docs.streamlit.io/develop/concepts/architecture/fragments  
[26] Streamlit, “Using forms”. https://docs.streamlit.io/develop/concepts/architecture/forms  
[27] Grafana, “Dashboard best practices”. https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/best-practices/  
[28] Datadog, “Create an Integration Dashboard”. https://docs.datadoghq.com/extend/integrations/create-an-integration-dashboard/  
[29] ManageEngine OpManager, “Widgets”. https://www.manageengine.com/network-monitoring/help/widgets.html  
[30] Datadog, “Best practices for maintaining relevant dashboards”. https://docs.datadoghq.com/dashboards/guide/maintain-relevant-dashboards/
