# Agente offline no painel com o serviço ativo no cliente

## Sintoma

O painel mostra **OFFLINE** e "Último contato" parado em um horário antigo, embora servidor e agente estejam no ar. `synapse-agent status` mostra `Estado: ATIVO`, mas esse rótulo indica apenas que o `config.json` está pareado e não revogado — ele não prova que o servidor está aceitando a telemetria.

## Como o servidor calcula o offline

Cada envio aceito em `/api/agent/v1/ingest` atualiza `agent_registrations.last_seen_at`. Sem envio aceito durante o intervalo configurado — padrão atual: 5 minutos — o painel marca OFFLINE. Uma rejeição de segurança (replay, relógio, chave) **não** atualiza o contato, por projeto.

## Causas mais comuns de rejeição permanente

HTTP 401: chave inválida e falhas de autenticação/replay; HTTP 403: agente revogado, não cadastrado ou geração de chave divergente.

| Rejeição | Código HTTP | Causa | Resolução |
|---|---|---|---|
| `timestamp_out_of_window` | HTTP 401 | Relógio do cliente diferente do servidor em mais de 5 minutos (comum após queda de energia ou suspensão de VM). | Sincronizar o relógio no cliente: Linux `sudo timedatectl set-ntp true`; Windows `w32tm /resync`; macOS `sudo sntp -sS time.apple.com`. O agente volta sozinho em até 2 minutos. |
| `replay_detected` | HTTP 401 | O banco do servidor já tem uma sequência maior (restauração de backup do PostgreSQL ou `config.json` restaurado de uma cópia antiga). | Na versão 1.2.4 o agente ressincroniza o contador automaticamente. Em versões anteriores, renegocie: **Revogar e refazer negociação** no painel e execute `enroll` no cliente. |
| `agent_not_enrolled` / `agent_revoked` / `key_generation_mismatch` | HTTP 403 | Chaves invalidadas (revogação ou reinstalação da máquina). | Gerar novo token no painel e executar `synapse-agent enroll`. |
| Erro de rede / TLS | Rede/TLS | Firewall, DNS local ou certificado. | Testar `curl --cacert /caminho/server.crt https://servidor:8766/health` e revisar `--ca-cert`; não desative a validação TLS. |

## Passos de diagnóstico no cliente

Use `/usr/local/bin/synapse-agent`, o caminho da instalação padrão; instalações personalizadas podem usar outro caminho. Os logs do servidor ficam em `/var/log/synapse-admin`, com fallback configurável por `SYNAPSE_LOG_DIR`.

```bash
# 1. Forçar um envio imediato: mostra o erro exato devolvido pelo servidor
sudo /usr/local/bin/synapse-agent once --config /etc/synapse-agent/config.json

# 2. Status com último envio aceito e último erro
sudo /usr/local/bin/synapse-agent status --config /etc/synapse-agent/config.json

# 3. Log do serviço
sudo journalctl -u SynapseAgent -n 50 --no-pager

# 4. Relógio do cliente (compare com 'date -u' no servidor)
timedatectl status
```

## No servidor

```bash
date -u
sudo journalctl -u synapse-admin.service --since "-15 min" --no-pager | grep -E 'agent_ingest_rejected|ingest'
```

O log `agent_ingest_rejected` registra o motivo (`replay_detected`, `timestamp_out_of_window` etc.) sem dados sensíveis.

## Correções incluídas na versão 1.2.5

- Pareamento e telemetria repetem automaticamente (até 5 tentativas, backoff exponencial com jitter) em falhas de rede, HTTP 429/502/503/504, respeitando `Retry-After` (máximo 60 s). Antes, um único 503 do servidor perdia o ciclo.
- Se o servidor responde `replay_detected` com `last_seq` igual à sequência enviada, o agente entende que o envelope já foi processado (resposta perdida) e segue normalmente, em vez de entrar em ressincronização.
- `waitOrCancel`: o agente desliga rápido mesmo durante as esperas de nova tentativa.
- Testado com 200, 400, 600 e 800 agentes reais; veja [SEGURANCA_SERVIDOR_ANTIATAQUES.md](SEGURANCA_SERVIDOR_ANTIATAQUES.md).

## Correções incluídas na versão 1.2.4

- O servidor devolve `server_time` e `server_last_seq` na rejeição.
- O agente diferencia relógio e replay, mostra a diferença em segundos, ressincroniza a sequência sozinho e registra o último erro no `config.json`.
- `synapse-agent status` exibe **Último envio aceito**, **Último erro de envio** e a dica para `checks results`.
