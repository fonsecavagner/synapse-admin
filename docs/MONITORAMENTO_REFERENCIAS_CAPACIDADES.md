# Referências de capacidades de monitoramento e aplicação no Synapse

Atualizado em 20/12/2026. Este documento registra conceitos de produto observados em documentação pública e como foram aplicados no Synapse. O projeto implementa funções próprias e não incorpora código ou plugins proprietários de outros produtos.

## Conceitos usados como referência

- **ferramenta de monitoração de mercado:** host tags como condições estáveis de regras e descoberta/configuração de itens monitorados. No Synapse, tags de host podem direcionar regras, enquanto o catálogo próprio de itens preserva a coleta já fornecida pelo agente e por SNMP.
- **ferramenta de monitoração de mercado:** descoberta de entidades, filtros e tratamento cuidadoso de itens que deixam de ser observados. No Synapse, novas entidades ficam pendentes de aprovação; itens desaparecidos tornam-se órfãos e depois retidos, sem apagar registros ou histórico.
- **ferramenta de monitoração de mercado:** saída de checks com estado e dados de performance limitados. O catálogo atual inclui API REST, plugins remotos, SCA e checagens nativas do agente; os antigos probes declarativos DNS/TCP/TLS/HTTP/SSH não fazem parte da política atual.
- **ferramenta de monitoração de mercado:** dependências de alertas, manutenção, limiares e distribuição de carga. No Synapse, regras têm dependências e janela diária de manutenção UTC; checks são concorrentes de forma limitada e o agente envia métricas de carga.


## Capacidades implementadas

### Manutenção e dependências de alertas

A configuração global aceita uma janela diária em UTC. Dentro dela, as notificações são suprimidas; a coleta continua. Regras podem depender de outras regras. Uma dependência ausente, desabilitada ou silenciada impede o envio da regra dependente. Ciclos e referências inválidas são descartados na normalização.

### Probes DNS, TCP, TLS e HTTP(S)

Para APIs, consulte **MONITORAMENTO_REST_API_REFERENCIAS.md**; para instalação e recursos por plataforma, consulte **INSTALACAO_AGENTES.md**. Não configure campos `native_checks` de rede/SSH removidos.

### Descoberta, aprovação e retenção

O servidor registra entidades descobertas de agentes e SNMP com payload filtrado, limites de tamanho e quantidade, e estados pendente, aprovado, órfão e retido. A descoberta não ativa automaticamente a monitoração. Aprovação e rejeição são operações administrativas limitadas ao cliente exibido no escopo autorizado. Entidades ausentes passam a órfãs; após 30 dias, a política padrão apenas altera o estado para retido. Não há exclusão física desses registros pela rotina de retenção.

### Carga e limitação por coletor

O agente evita sondagens SNMP repetidas em intervalo inferior a um minuto, salvo quando a configuração dos alvos muda. O payload contém goroutines em uso, quantidade de plugins e duração da coleta; a interface administrativa exibe esses dados do último ciclo recebido. Os limites de plugins e checks REST são aplicados também no agente, mesmo quando a política recebida ultrapassa o máximo.

### Limiares e dados de performance

O backend valida limiares de CPU, RAM, disco e TCP. Rejeita campos desconhecidos, booleanos, números não finitos, valores fora das faixas e pares WARN/CRIT fora de ordem. A atualização é atômica: em caso inválido, a configuração anterior ou os valores padrão permanecem. Regras por disco também são normalizadas no servidor.

## Arquivos e validação

A interface administrativa e os contratos de política ficam em `monitoring_ui.py` e `telemetry.py`. A normalização e o envio das regras de alerta ficam em `monitoring_notifications.py`. Os checks de API REST são mantidos separados dos plugins remotos; as antigas sondas DNS/TCP/TLS/HTTP/SSH foram retiradas do código do agente.

Valide os recursos atuais conforme o manifesto publicado e os testes do checkout; o relatório de validação de 20/12 é histórico.
