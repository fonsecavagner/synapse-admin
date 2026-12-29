# Registro de validação — regras e recomendações de monitoração

> **Registro histórico (não é guia vigente).** Consulte **INSTALACAO_AGENTES.md** e **MANUAL_DE_USO.md** para instalação e operação; os resultados abaixo não atestam a versão atual.
> `/tmp/controle` e `PYTHONPATH` registram apenas a execução de 20/12. Valide a distribuição recebida para regras, chamados, SCA, SNMP, API REST e plugins; não há checks declarativos DNS/TCP/TLS/HTTP/SSH.

Data: 20/12/2026.

Registro de validação histórica do checkout de 20/12/2026; não use esse caminho como instrução de instalação ou suporte.

- Execute a validação atual no diretório da distribuição recebida, conforme as instruções do guia de testes; este resultado não atesta a versão atual. Histórico da execução: `PYTHONPATH=/tmp/controle pytest -q`: 136 testes aprovados, 1 ignorado e 30 subtests aprovados.
- `python3 -m py_compile app.py monitoring_ui.py monitoring_notifications.py monitoring_host_tags.py telemetry.py agent_api.py tests/test_monitoring_notification_rules.py tests/test_telemetry_discovery.py`: aprovado.
- `cd synapse-agent && go test ./...`: aprovado para todos os pacotes Go.
- Testes focados de regras, descoberta e schema inicial: 29 testes aprovados e 7 subtests aprovados antes da inclusão dos novos casos de probes.
- A validação atual deve cobrir regras numéricas, comportamento, chamados, SCA, SNMP, API REST e plugins; os antigos checks declarativos não são recursos suportados.

A cobertura inclui normalização de regras e IDs únicos de cinco dígitos, detecção de IDs legados duplicados, dependências, janela de manutenção, correspondência por cliente/tag/regex, recursos então suportados, validação de limiares, descoberta, escopo por cliente e retenção não destrutiva. Nenhum teste depende de um banco de produção.

O pacote full inclui fontes, agente e documentação. Ele exclui segredos (`.env`), logs, dumps/bancos, caches, ambientes virtuais e binários compilados. O hash SHA-256 do pacote final é registrado junto ao arquivo de distribuição.
