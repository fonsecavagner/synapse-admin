# Registro de validação — regras e recomendações de monitoração

Data: 20/12/2026.

Validações executadas no checkout de desenvolvimento `/tmp/controle`, sem conexão ou alteração de banco PostgreSQL de produção.

- `PYTHONPATH=/tmp/controle pytest -q`: 136 testes aprovados, 1 ignorado e 30 subtests aprovados.
- `python3 -m py_compile app.py monitoring_ui.py monitoring_notifications.py monitoring_host_tags.py telemetry.py agent_api.py tests/test_monitoring_notification_rules.py tests/test_telemetry_discovery.py`: aprovado.
- `cd synapse-agent && go test ./...`: aprovado para todos os pacotes Go.
- Testes focados de regras, descoberta e schema inicial: 29 testes aprovados e 7 subtests aprovados antes da inclusão dos novos casos de probes.
- Testes offline verificam que falha de check configurado produz CRIT e estado CRIT, e que um check não configurado enviado no payload é ignorado.

A cobertura inclui normalização de regras e IDs únicos de cinco dígitos, detecção de IDs legados duplicados, dependências, janela de manutenção, correspondência por cliente/tag/regex, checks declarativos, validação de limiares, descoberta, escopo por cliente e retenção não destrutiva. Nenhum teste depende de um banco de produção.

O pacote full inclui fontes, agente e documentação. Ele exclui segredos (`.env`), logs, dumps/bancos, caches, ambientes virtuais e binários compilados. O hash SHA-256 do pacote final é registrado junto ao arquivo de distribuição.
