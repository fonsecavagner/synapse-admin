# Segurança do servidor: ataques web, DDoS, invasão, roubo de dados, fileless e dimensionamento

Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project. AGPL-3.0-only (veja `LICENSE`).

> [!TIP]
> 🍕 **Apoie o projeto.** Se você gostou do projeto, me pague uma pizza. **Pix:** `pix@vagnerfonseca.com.br` *Sua contribuição é bem vinda.*
>
> O Synapse Admin é desenvolvido de forma independente e distribuído gratuitamente sob a AGPL-3.0. Se ele economizou seu tempo ou ajudou a organizar sua empresa, considere uma contribuição. É opcional, sem contrapartida e não dá acesso a suporte ou licença comercial.

Revisão de 23/12/2026, incluindo o teste de carga de agentes com 200, 400, 600 e 800 agentes.

Este documento responde à pergunta "o servidor está protegido contra ataques pela web, DDoS, tentativas de invasão, roubo de dados e ataques fileless?". Mostra o que já existia, o que foi corrigido, como instalar a proteção, como auditar o servidor e qual hardware usar conforme a quantidade de agentes e hosts monitorados.

## 1. Resposta curta

Antes desta versão o sistema já tinha uma boa base de segurança de aplicação: login próprio com bloqueio de conta, MFA TOTP, cookies HttpOnly/SameSite=Strict, consultas SQL parametrizadas, TLS nas três portas, telemetria de agentes cifrada e assinada com chave por agente e triagem de scripts antes do envio. Faltava a camada de defesa do servidor: cabeçalhos de segurança, limites por IP, firewall, fail2ban, ajustes de kernel, isolamento do serviço e auditoria operacional. **Sem essas camadas, o servidor não deveria ficar exposto diretamente à internet.**

Depois desta versão, a proteção existe em cinco camadas (aplicação, transporte, proxy, firewall e sistema operacional). Durante a validação, foram ainda encontrados e corrigidos sete defeitos reais que afetavam estabilidade sob carga e apareciam como "HTTP 500 internal_error" no agente (seção 8).

## 2. Camadas de proteção

| Camada | Componentes | Protege contra |
|---|---|---|
| 1. Aplicação | Login com bloqueio por conta e limite por IP (HMAC do IP, nunca IP em claro), MFA TOTP com contador anti-replay, sessão persistente com lease por aba, permissões e escopo de clientes, auditoria | Força bruta, sequestro de sessão, acesso indevido a dados de outros clientes |
| 2. Streamlit e gateway (`streamlit_security.py`, `run_streamlit_hardened.py`, `session_cookie_gateway.py`) | Cabeçalhos (HSTS, CSP, nosniff, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP), TLS 1.2+ com ciphers modernos, Host allow-list, limite de upload, limite de requisições e websockets por IP, limite de concorrência | XSS, clickjacking, sniffing, downgrade de TLS, abuso por bots, upload gigante |
| 3. API de agentes (`agent_api.py`) | TLS 1.2+, assinatura Ed25519 por agente, envelope AES-GCM, janela de relógio, anti-replay por sequência, limite de corpo (2 MiB), limite de profundidade e de quantidade de valores no JSON, timeouts, semáforo de processamento, teto de conexões, limite por IP, novas tentativas em deadlock | Agentes falsos, replay, injeção de payload, esgotamento de memória e threads |
| 4. Proxy reverso opcional (nginx, `deploy/nginx/`) | TLS 1.3/1.2, `limit_req`/`limit_conn`, timeouts anti-slowloris, bloqueio de sondagens (444), HTTP para HTTPS, oculta as portas internas | Varredura, slowloris, flood HTTP, exposição direta do Streamlit |
| 5. Firewall e sistema | `scripts/install_protection.sh` com **ufw ou iptables** (escolha do administrador), fail2ban (jails `synapse-security`, `synapse-agent-auth`, `synapse-nginx`, `sshd`, `recidive`), sysctl anti-spoofing/SYN flood, drop-ins systemd com `NoNewPrivileges`, `SystemCallFilter` e `MemoryDenyWriteExecute`, perfil AppArmor opcional | Varredura de portas, banimento de atacantes, spoofing, SYN flood, escalada de privilégios, malware e fileless |

## 3. Ataques pela web (XSS, CSRF, clickjacking, injeção)

**Já existia:** XSRF do Streamlit habilitado, cookies HttpOnly, SameSite=Strict e Secure no gateway, consultas SQL sempre parametrizadas (não foi encontrada injeção SQL na revisão) e escape padrão do Streamlit para textos.

**Adicionado:**
- Content-Security-Policy compatível com o Streamlit (sem `unsafe-eval`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, `Permissions-Policy` sem câmera, microfone e geolocalização, e `Cross-Origin-Opener-Policy`.
- `Strict-Transport-Security` (HSTS) de 1 ano com `includeSubDomains` no modo TLS ou proxy.
- `server.allowedHosts`: a aplicação só responde aos hosts listados em `SYNAPSE_ALLOWED_HOSTS`, sempre mesclados com os hosts derivados de `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN`, `PUBLIC_APP_URL`, `localhost`, `127.0.0.1` e `[::1]`. Isso bloqueia ataques de DNS rebinding. A variável aceita nomes ou IPs separados por vírgula, sem esquema e sem porta; `*` desativa a proteção. Guia completo em [INSTALACAO_SERVIDOR_E_CONFIGURACAO.md](INSTALACAO_SERVIDOR_E_CONFIGURACAO.md), seção 3.4.
- Upload máximo reduzido de 200 MB (padrão do Streamlit) para 25 MB (`SYNAPSE_MAX_UPLOAD_MB`). A mensagem WebSocket fica em 50 MB e o estado de widgets em 25 MB.
- O agente de IA integrado do Streamlit (`enableAgentApi`) foi desligado explicitamente, a telemetria de uso do Streamlit foi desligada e o file watcher também.
- O cabeçalho `Server` foi removido para não revelar versões.
- **Hosts aceitos pelo Streamlit:** `SYNAPSE_ALLOWED_HOSTS` é sempre mesclado com o host de `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN` e `PUBLIC_APP_URL`. Uma lista parcial no `.env` (ex.: `controle.vagner.local` depois da troca do DNS para `synapse.vagner.local`) fazia o Streamlit recusar a própria sessão com `Rejecting WebSocket connection with disallowed Origin or Host header`, e o painel ficava em branco. O instalador não grava mais uma lista fixa.

## 4. DDoS e abuso de recursos

**Limites ativos:**

| Limite | Valor padrão | Variável |
|---|---|---|
| Streamlit: requisições HTTP por IP | 600 a cada 10 s (responde 429) | `SYNAPSE_STREAMLIT_HTTP_PER_10S` |
| Streamlit: WebSockets por IP | 6 | `SYNAPSE_STREAMLIT_WS_PER_IP` |
| Streamlit: requisições de saúde | 60 por minuto | — |
| Streamlit: concorrência | 512, backlog 512, keep-alive 15 s | — |
| Streamlit: versão mínima | 1.68 (servidor starlette/uvicorn, necessário para os limites e cabeçalhos) | `requirements.txt` |
| Gateway de sessão: POST por IP | 120 por minuto (429 com `Retry-After: 30`) | — |
| API de agentes: pareamento por IP | 30 por minuto | `SYNAPSE_AGENT_ENROLL_PER_IP_MIN` |
| API de agentes: telemetria por IP | 300 por minuto | `SYNAPSE_AGENT_INGEST_PER_IP_MIN` |
| API de agentes: processamento simultâneo | 32 (o excedente recebe 503 com `Retry-After: 2`) | `SYNAPSE_AGENT_API_WORKERS` |
| API de agentes: conexões simultâneas | 256 (acima disso a conexão é fechada e o agente reenvia) | `SYNAPSE_AGENT_API_MAX_CONNECTIONS` |
| API de agentes: fila do socket | 512 | `SYNAPSE_AGENT_API_BACKLOG` |
| API de agentes: corpo | 2 MiB, profundidade 24, até 20 000 valores | — |
| API de agentes: salto de sequência | 10 000 | `MAX_SEQ_JUMP` (código) |
| nginx (modo proxy), navegador | `location /`: `limit_req 15r/s burst 60 nodelay` e `limit_conn 30` por IP; `/static/`: `limit_conn 96`, `burst 200`; `/_stcore/health`: `limit_conn 16`; recusas devolvem 429 (gateway: 4r/s) | `deploy/nginx/synapse-admin.conf` |
| nginx (modo proxy), agentes (`/api/agent/`) | perfil 600: `limit_req 40r/s burst 600 nodelay`, `limit_conn 300` por IP, upstream `max_conns=256` com keepalive | `deploy/nginx/synapse-admin.conf` + `scripts/tune_for_agents.sh` |
| iptables (opção do instalador) | 60 novas conexões SYN/s por origem, 80 conexões simultâneas por IP, ICMP 10/s | `install_protection.sh` |
| sysctl | SYN cookies, backlog 4096, `somaxconn` 4096 | `deploy/sysctl/90-synapse-hardening.conf` |

**Importante:** DDoS volumétrico (centenas de Gbps, reflexão DNS/NTP, botnets) **não pode ser absorvido por um servidor sozinho**. Esses limites protegem contra DDoS de aplicação (camada 7), slowloris e varreduras. Contra DDoS volumétrico, use proteção do provedor, Cloudflare, firewall do datacenter ou um scrubbing center.

**Muitos agentes atrás do mesmo IP** (NAT corporativo ou coletor compartilhado): ajuste `SYNAPSE_AGENT_ENROLL_PER_IP_MIN` e `SYNAPSE_AGENT_INGEST_PER_IP_MIN` para um valor acima de `agentes ÷ intervalo em segundos × 60`, mais uma margem.

### 4.1 Atualização das regras de proteção

Ao instalar uma versão nova, a proteção não precisa ser refeita à mão. O `scripts/update_protection.sh` repõe as configurações de `deploy/` que mudaram (nginx, fail2ban, sysctl, logrotate, drop-ins), instala as que faltam e preserva o que é local (domínio, certificado, agentes na 443, perfil do `tune_for_agents.sh`, `ignoreip`, `ufw`). O timer `synapse-protection-update.timer` o executa todo dia; `sudo bash scripts/update_protection.sh` aplica na hora e `--status` mostra se há pendência. Detalhes na seção 6.1 de INSTALACAO_SERVIDOR_E_CONFIGURACAO.md.

## 5. Tentativas de invasão

- **Login:** bloqueio automático da conta após N tentativas (padrão 4 em 4 h, configurável), limite por IP com hash HMAC e MFA TOTP. Cada falha é gravada em `/var/log/synapse-admin/security.log` (diretório padrão dos logs do Synapse; `SYNAPSE_LOG_DIR` troca).
- **fail2ban:** lê `/var/log/synapse-admin/security.log` com dois filtros: `synapse-security` (eventos `auth_failure`, `mfa_failure`, `login_blocked`, `gateway_forbidden`, `streamlit_rate_limited`, `security_scan_blocked`: 10 em 10 min) e `synapse-agent` (`agent_auth_failure`, `agent_rate_limited`: 20 em 10 min, para não banir um escritório por uma tentativa legítima de agente), além do log do nginx (status 400/403/404/405/429/444: 40 em 5 min). Bane o IP no firewall por tempo crescente, e a jail `recidive` bane por 1 semana quem for banido 3 vezes. O SSH tem jail própria.
- **Firewall:** fechado por padrão (ufw `deny incoming`), com portas liberadas só para a rede confiável (`LAN_CIDR`, padrão `192.168.0.0/16`). No modo nginx, o Streamlit e o gateway escutam apenas em `127.0.0.1`.
- **systemd:** o serviço roda como usuário `synapse`, sem root, com `NoNewPrivileges=yes`, `ProtectSystem=strict` (sistema de arquivos somente leitura, exceto `/opt/Synapse`), `ProtectHome=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=` vazio, `RestrictAddressFamilies` limitado, `SystemCallFilter=@system-service` sem as syscalls privilegiadas, `MemoryDenyWriteExecute=yes`, `MemoryMax=6G`, `TasksMax` e `CPUQuota=600%`.
- **AppArmor (opcional):** perfil `opt.Synapse.app.py` em modo complain, para observar e depois impor regras de arquivos.

### 5.1 Varredura do worm "React2Shell"/Lilith (log de 29/12/2026)

Pouco depois do servidor ficar público, um IP (15.204.221.106, OVH, fora do Brasil) fez 26 pedidos em poucos segundos: `/@fs/proc/self/environ`, `/console/@fs/...`, `/app/@fs/...`, `/admin/@fs/...`, `/vite/@id/__vite-browser-external:...` e uma URL gigante com código JavaScript (payload `_lilith_v3`, assinatura `Root=1-v39-...` e cabeçalho `x-amzn-trace-id`). São as assinaturas do worm que explora o React2Shell (CVE-2025-55182, React Server Components) e o `@fs` do servidor de desenvolvimento Vite; ele espalha backdoors (Lilith / GHOSTRAT) em servidores Node.js/Next.js/Vite.

**Efeito no Synapse:** nenhum dado vazou. O Synapse é Streamlit atrás do nginx e não tem Vite nem Next.js; o nginx encaminhou os pedidos ao painel, que devolveu a página inicial (200, ~2,9 KB compactados) em vez do conteúdo de `/proc/self/environ`. Não houve execução de código. Os riscos reais eram (1) cada pedido custava CPU do Python, (2) o scanner mapeava o servidor e podia voltar com outro exploit e (3) a jail `synapse-nginx` só bane 400/403/404/429/444 — como as sondas respondiam 200, o IP não seria banido.

**Bloqueio (1.6.43):**
- nginx: um mapa `$synapse_probe` (`deploy/nginx/synapse-http.conf`) com os caminhos de outros produtos e exploits (`@fs`, `@id`, `@vite`, `__vite`, `import.meta`, `_next`, `__next`, `/proc/self`, `/\.env`, `/\.git`, `/\.svn`, `/\.hg`, `wp-*`, `xmlrpc.php`, `*.php`, `phpmyadmin`, `actuator`, `cgi-bin`, `server-status`, `hnap1`, `boaform`, `/etc/passwd`, `vendor/phpunit`, `../`, `wordpress`, `mu-plugins`, `configuration.php`, `_lilith`). Ele é avaliado com `if ($synapse_probe) { return 444; }` no nível do server: porta 80, porta 443 do domínio e porta 443 padrão (IP/outro nome, que devolve 421). O nginx fecha sem resposta e a linha `status=444` vai para os logs. Testado com curl: sondas 444; rotas legítimas (`/`, `/?page=2`, `/chamados?id=`, `/_stcore/host-config`, `/_stcore/health`, `/~/+/media/...`, `/static/...`) 200; HTTP 308 para HTTPS; desafio ACME do Let's Encrypt servido na 80.
- fail2ban: jail `synapse-exploit` (filtro `synapse-exploit.conf`), 2 ocorrências em 10 min = banimento de 1 semana em todas as portas (e o `recidive` amplia a reincidência). O filtro reconhece os 25 pedidos do ataque e nenhuma rota legítima.
- **Atenção ao formato do log.** No formato `synapse_sec` (443) a data vem como `[29/Dec/2026 21:51:44 +0000]`; no combined (80) vem `[29/Dec/2026:21:51:44 -0300]`. Os filtros aceitam os dois e um prefixo opcional do syslog.
- **Regras por comportamento, não por IP.** Os IPs de varredura mudam a cada dia; por isso nenhuma regra depende de endereço fixo:
  - `synapse-exploit` (1 semana): pediu caminho de outro produto ou de exploit (lista acima).
  - `synapse-scan` (1 semana, todas as portas): TLS ClientHello (`\x16\x03`) enviado à porta 80, `CONNECT host:porta` (proxy aberto), `GET http://outro-site`, `/MGLNDD_...` (bot) ou método que o Synapse nunca usa (PUT, DELETE, TRACE, PROPFIND, PRI...).
  - `synapse-nginx` (4 h): muitas respostas de erro num intervalo curto (400, 403, 404, 405, 421, 429, 444) — pega a varredura lenta.
  - `synapse-security` / `synapse-agent-auth`: falhas de senha/MFA e de agente (inalteradas).
  - `recidive` (1 semana): quem for banido 3 vezes.
- As jails `synapse-exploit`, `synapse-scan` e `synapse-nginx` leem **os dois logs**: `/var/log/nginx/synapse_access.log` (443) e `/var/log/nginx/synapse_access80.log` (80). O instalador cria os arquivos das jails (inclusive os `logpath` escritos em várias linhas).

**Para o administrador:** mantenha o nginx como única porta pública, confira `status=444` e `status=429` em `/var/log/nginx/synapse_access80.log` e `/var/log/nginx/synapse_access.log`, e rode `sudo python3 scripts/analyze_access_log.py --hours 24` para a revisão diária (seção 5.2).

### 5.2 Varredura da porta 80 e análise dos logs (1.6.43)

Depois da abertura pública, a porta 80 recebeu dezenas de varreduras em poucas horas (log de 29–30/12/2026). Nenhuma era usuário: todas pediram coisas que o Synapse não tem, enviaram protocolo errado ou se identificaram como ferramenta de varredura.

| Comportamento | Exemplos do log | Efeito antes de 1.6.43 | Regra que trata |
|---|---|---|---|
| TLS na porta 80 | `\x16\x03\x01...` (69.164.216.75, 212.102.40.218, 172.236.228.197, 147.185.132.106, 185.242.226.112) | 400 e 308; nunca chega ao painel | `synapse-scan` |
| Proxy aberto | `CONNECT ip.ifconfig.dpdns.org:443` (138.2.225.106) | 308; o Synapse não é proxy | `synapse-scan` |
| Bot de "Minecraft" | `MGLNDD_147.224.247.195_80` (51.8.81.40) | 400 | `synapse-scan` |
| Repositório exposto | `/.git/config`, `/.git/HEAD`, `/.svn/*`, `/.hg/*` (45.138.12.88, 45.130.203.151) | 308/400 | mapa `$synapse_probe` + `synapse-exploit` |
| Outros produtos | `/actuator/health` (zgrab, 20.40.233.159), `/wordpress/`, `/wp-login.php`, `/version` | 308/400 | idem |
| Navegador falso em nuvem | `GET /` com User-Agent `zgrab`, Palo Alto, "Chrome/153" inexistente (OVH, DigitalOcean, Oracle, Azure, GCP, Tencent) | 308/400 | `synapse-nginx` (volume) e analisador |

**Analisador de logs (`scripts/analyze_access_log.py`).** Lê os logs do nginx (443, 80, `access.log` e `error.log` quando existirem) e classifica cada IP por comportamento: **malicioso** (sonda, TLS na 80, proxy aberto, MGLNDD, método inválido), **suspeito** (User-Agent de varredor ou só erros sem página legítima) ou **normal**. Buscadores legítimos (Googlebot, Bingbot, DuckDuckBot, Yandex...) não são sinalizados. O IP de conexão válida do administrador pode ser indicado com `--trust IP`: ele aparece como **válido** e o analisador lista os erros de sistema dele (5xx, 403, 421).

```bash
sudo python3 scripts/analyze_access_log.py                    # visão geral
sudo python3 scripts/analyze_access_log.py --hours 24         # últimas 24 h
sudo python3 scripts/analyze_access_log.py --trust 203.0.113.10   # conexão válida: erros de sistema
sudo python3 scripts/analyze_access_log.py --json > relatorio.json
sudo python3 scripts/analyze_access_log.py --ban              # mostra os comandos de ban
sudo python3 scripts/analyze_access_log.py --ban --yes        # bane os maliciosos na jail certa
```

**Conexão válida do administrador.** No log enviado, o único IP do administrador (201.18.143.103) teve dois pedidos às 21:51:44: `GET /_stcore/health` com **403** e `GET /_stcore/host-config` com 200. Não era ataque nem erro do navegador: o nginx da versão anterior não encaminhava `/_stcore/health`, e o Streamlit mostrava "Cannot connect to Streamlit (HTTP status: 403)". Foi corrigido na 1.6.42 (`location = /_stcore/health` encaminhado ao Streamlit e testado); depois de atualizar o nginx, o pedido volta 200. Nenhum outro erro de sistema apareceu para esse IP.

## 6. Roubo de dados

- **Em trânsito:** TLS 1.2+ (ou 1.3 no nginx) em todas as portas, HSTS, ciphers modernos (ECDHE com AES-GCM ou ChaCha20), sem compressão TLS (anti-CRIME). A telemetria dos agentes é cifrada ponta a ponta (X25519 + AES-GCM) e assinada (Ed25519), com chave própria por agente.
- **Em repouso:** `APP_ENCRYPTION_KEY` protege credenciais SMTP, SNMP e Telegram, chaves de sessão e backup. O `.env` fica com permissão 0600. O `/var/log/synapse-admin/security.log` fica com 0600 e guarda os IPs e apenas o hash HMAC da conta. O log de sessão é anônimo.
- **Contra sequestro da conta de administrador:** MFA (configurável), bloqueio de conta, permissões por módulo, escopo por cliente e auditoria de todas as ações.
- **Contra vazamento de sessão:** cookies HttpOnly, Secure e SameSite=Strict, lease por aba, logout e tempo de ociosidade.

Recomendação adicional: criptografia de disco (LUKS) para o volume de dados e backup cifrado guardado fora do servidor. O `backup_worker` já gera arquivo cifrado.

## 7. Ataques fileless

Ataques fileless não deixam arquivo: injetam código em memória, usam syscalls incomuns ou ferramentas legítimas (`python -c`, `curl | bash`) e scripts sem extensão.

**Controles:**
- `MemoryDenyWriteExecute=yes` no systemd. O processo não pode marcar memória como executável, o que impede a execução de shellcode injetado.
- `SystemCallFilter=@system-service ~@privileged ~@mount ~@cpu-emulation ~@debug ~@obsolete`. Remove as syscalls usadas por ataques, como ptrace, bpf, mount, reboot, kexec, iopl e perf.
- `NoNewPrivileges` e `CapabilityBoundingSet` vazio: nada roda com privilégio a mais, mesmo se explorado.
- `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1` e `kernel.yama.ptrace_scope=2` impedem a leitura de ponteiros do kernel, do dmesg e o ptrace entre processos.
- **Na plataforma:** todo script ou plugin enviado aos agentes passa por regras de código malicioso conhecido (backdoors, miners, reverse shells, downloaders), ClamAV e teste de sintaxe. Só um administrador com escopo global pode habilitar e atribuir. **Corrigido nesta versão:** antes, um perfil com edição de monitoração podia atribuir um script já habilitado.
- **No agente:** validação do hash SHA-256 e da assinatura da política, recusa de symlinks ao gravar plugins e gravação em diretório privado com temp+rename.

Limitação: um script aprovado pelo administrador **executa sem sandbox** no host do agente. Esse é o modelo definido no projeto, com ciência explícita do administrador. A defesa fileless, nesse caso, é a auditoria do código e a execução com o usuário do serviço do agente.

## 8. Defeitos encontrados no teste de carga (corrigidos)

| # | Sintoma | Causa | Correção |
|---|---|---|---|
| 1 | Agente recebia `HTTP 500 internal_error` em cada telemetria | `SELECT ... FROM users WHERE active=TRUE`, mas a coluna `users.active` é INTEGER, o que gera o erro PostgreSQL "operator does not exist: integer = boolean". **Provavelmente é a causa do HTTP 500 visto em produção.** | `WHERE active=1` em `agent_api.py` |
| 2 | Mesmo erro em máquinas com 32 GB de RAM ou mais, ou com uptime alto | `telemetry_samples.ram_total_bytes`, `uptime_seconds` e os contadores TCP eram INTEGER (máximo 2 147 483 647), o que gerava "integer out of range" | Colunas viram BIGINT nas novas instalações, com migração idempotente `ALTER COLUMN ... TYPE BIGINT` em `ensure_telemetry_schema` |
| 3 | Centenas de agentes com `TLS handshake timeout` ao reconectar | A fila do socket da API era 5 (padrão do Python) e o handshake TLS rodava no thread principal | `request_queue_size=512` e handshake executado na thread da requisição |
| 4 | `HTTP 503 resposta vazia` e timeouts em picos | Os agentes não repetiam o envio e o servidor devolvia 503 | O cliente Go repete com backoff exponencial e respeita `Retry-After` (pareamento e telemetria, até 5 tentativas) |
| 5 | `DeadlockDetected` e `SSLEOFError` no log da API | Ingestões simultâneas e cliente fechando a conexão antes da resposta | Ingestão repetida até 4 vezes em deadlock (é idempotente); `SSLEOFError` tratado sem log de erro |
| 6 | "sequência anti-replay não estabilizou após 3 tentativas" | A resposta foi perdida: o servidor já tinha processado o envelope, mas o agente não recebeu a confirmação | Novo `ErrAlreadyApplied`: se o servidor responde `replay_detected` com `last_seq == seq enviada`, o agente trata como sucesso |
| 7 | `can't start new thread` e PostgreSQL "could not fork" | Havia uma thread por conexão, sem teto | Teto de conexões simultâneas (256) e de processamento (32) |

## 9. Teste de carga de agentes (200, 400, 600 e 800 agentes)

### 9.1 Como reproduzir

Ambiente de laboratório: PostgreSQL 16 descartável, API de agentes com TLS em 127.0.0.1 e agentes reais (`synapse-agent` compilado) com máquinas sintéticas (`Carga NNNN`). Todos os agentes partiram da mesma máquina (um único IP), por isso os limites por IP foram elevados para isolar a capacidade do servidor.

```bash
export DATABASE_URL='host=/var/run/postgresql dbname=synapse_load user=synapse' APP_ENCRYPTION_KEY=...
# 1) criar máquinas sintéticas e tokens
python scripts/agent_load_test.py prepare --agents 200 --workdir /tmp/synapse-load
# 2) com a API apontando para o mesmo banco:
SYNAPSE_AGENT_ENROLL_PER_IP_MIN=5000 SYNAPSE_AGENT_INGEST_PER_IP_MIN=5000 python agent_api.py &
python scripts/agent_load_test.py run --workdir /tmp/synapse-load --agents 200 --cycles 2 \
  --parallel 150 --url https://127.0.0.1:8766 --ca tls/server.crt \
  --binary synapse-agent/dist/synapse-agent-linux-amd64 --api-pid $(pgrep -f agent_api.py)
```

O script mede o sucesso do pareamento, o tempo até todos parearem (p50/p95), os ciclos de telemetria com sucesso e com falha, a latência p50/p95/p99, a vazão, o RSS e a CPU do processo da API e a contagem de agentes ativos no banco. Cada nível usa um lote novo de tokens, porque tokens são de uso único.

### 9.2 Resultados

Ambiente: VM ARM64 do sandbox, sem tuning, PostgreSQL local e sem nginx. Foram executados 150 agentes por vez para simular agentes em máquinas distintas. "Servidor" é o tempo de processamento medido no servidor (campo `duration_ms` do log da API).

| Agentes | Pareamento OK | Tempo para parear (p50 / p95) | Telemetria OK | Latência servidor p50 / p95 sob carga | Latência servidor isolado | RSS pico da API | CPU da API (média) |
|---|---|---|---|---|---|---|---|
| 1 (isolado) | 1/1 | 0,1 s | 2/2 | 44 ms | 44 ms | 65 MB | 1% |
| 20 | 20/20 | 0,8 s / 0,9 s | 40/40 | 336 ms | — | 160 MB | 6% |
| 120 | 120/120 | — | 120/120 | 861 ms / 2,9 s | — | 160 MB | cerca de 20% |
| 200 | 200/200 | 4,4 s / 7,8 s | 397/400 | 2,8 s / 6,5 s | — | 279 MB | 22–43% |
| 400 | 400/400 | 4,7 s / 9,2 s | 800/800 | 2,8 s / 6,5 s | — | 160 MB | 22% |
| 600 | 543/600¹ | 5,3 s / 11,3 s | 1086/1086 | 3,7 s / 6,6 s (máx. 9,2 s) | 44 ms | 160 MB | 25% |
| 800 | 800/800 | 5,1 s / 11,0 s | 1600/1600 | 4,7 s / 7,1 s (máx. 11,0 s) | 44 ms | 160 MB | 23% |

¹ No teste de 600, 57 agentes foram recusados com 403 porque o script reutilizou tokens de lotes anteriores (tokens são de uso único; sobreposição de offset no laboratório). Os 543 restantes parearam e enviaram telemetria sem nenhuma falha. No teste de 800, com lote novo, houve 800/800.

As 3 falhas em 200 agentes foram timeouts do comando `once` (limite de 60 s do script), não do servidor. Em 600 e 800 agentes não houve erro 500, 503 nem perda de telemetria. Todos os 2399 requests HTTP do teste de 800 retornaram 200. O RSS da API ficou estável em cerca de 160 MB de 120 a 800 agentes, sem crescimento com o número de agentes (cada agente tem memória limitada e isolada).

Observações:
- O tempo de um ciclo `synapse-agent once` inclui a coleta local (CPU, processos, discos e rede), que levou de 8 s a 35 s no sandbox ARM sob carga. Por isso, a latência ponta a ponta do cliente não reflete o servidor. A métrica relevante para dimensionamento é a do servidor.
- A latência do servidor sobe de 44 ms para cerca de 1 a 3 s quando centenas de agentes enviam ao mesmo tempo, por contenção do GIL do Python. O processo usa cerca de um núcleo. Isso é aceitável: o agente aguarda a resposta e mantém spool local, então não há perda de dados.
- Depois das correções 1 a 7, **não houve erro 500 nem dado perdido** em nenhum nível até 800 agentes.
- Antes das correções, 400 agentes simultâneos falhavam com 503 e timeouts. Hoje o agente repete automaticamente.

### 9.3 Recomendações de hardware por quantidade de agentes e hosts monitorados

Premissas: o agente envia uma telemetria a cada 60 s; um item monitorado é um host com agente ou um alvo SNMP; a interface web é usada por 5 a 30 usuários; vale a retenção padrão de telemetria; o PostgreSQL está no mesmo servidor.

A carga de pico acontece após reboot ou queda de rede, quando N agentes reconectam em poucos minutos. Mediu-se uma capacidade de cerca de 20 a 40 ingestões/s por núcleo dedicado à API de agentes (threads Python, sandbox ARM). Um servidor x86-64 moderno com SSD NVMe tende a ser 2 a 3 vezes mais rápido. Em regime, a necessidade é N ÷ 60 ingestões/s.

| Faixa | Agentes ou hosts | vCPU | RAM | Disco (SSD) | Observações |
|---|---|---|---|---|---|
| Pequena | até 50 | 2 | 2–4 GB | 20 GB | configuração mínima, PostgreSQL padrão |
| Média | 50–200 | 2–4 | 4–8 GB | 40 GB | `SYNAPSE_AGENT_API_WORKERS=32` |
| Grande | 200–400 | 4 | 8–12 GB | 60–80 GB | PostgreSQL com `shared_buffers=1GB`; retenção de até 30 dias para itens de alta frequência |
| Muito grande | 400–800 | 4–8 | 12–16 GB | 100–150 GB | 6–8 vCPU; PostgreSQL em disco NVMe (preferencialmente separado); agentes atrás de NAT exigem elevar os limites por IP; nginx na frente |
| Corporativa | 800–2 000 ou mais | 8–16 | 16–32 GB | 200 GB ou mais | PostgreSQL dedicado e com tuning; avaliar dividir os agentes em grupos, cada um com sua porta e região, atrás de proxy ou balanceador |

Ajustes recomendados junto com o hardware:
- Sistema: `net.core.somaxconn=4096`, `net.ipv4.tcp_max_syn_backlog=4096` e `LimitNOFILE=65536` (este já vem no drop-in systemd).
- PostgreSQL: `max_connections` de 200 ou mais, `shared_buffers` com cerca de 25% da RAM (até 4 GB), `effective_cache_size` com cerca de 50% da RAM, `random_page_cost=1.1` com SSD e `checkpoint_completion_target=0.9`.

Regras práticas:
- Some cerca de 1 vCPU e 1 GB de RAM para cada 1 000 itens SNMP coletados a cada 5 minutos.
- Os itens monitorados por host (serviços, discos e plugins) aumentam o tamanho da telemetria, mas não a frequência de envio.
- Retenção maior aumenta o disco na mesma proporção: cerca de 1 KB por amostra. Com 800 agentes, são 1 440 amostras por dia por agente, ou cerca de 1,15 GB por dia.
- Deixe 50% de folga de CPU para o pico de reconexão.

### 9.4 Dimensionamento para 600 a 2000+ agentes (`scripts/tune_for_agents.sh`)

A instalação já sai dimensionada para **600 agentes**. Para outro volume, rode no servidor (como root) o perfil desejado; o script faz backup de cada arquivo em `/root/synapse-tune-backup-<data>/`, valida com `nginx -t` (e desfaz se falhar), aplica e recarrega os serviços.

```bash
sudo bash scripts/tune_for_agents.sh 800        # ou 1000, 1200, 2000, 2000+
sudo bash scripts/tune_for_agents.sh 1200 --dry-run   # só mostra
sudo bash scripts/tune_for_agents.sh --show           # perfil em uso
sudo bash scripts/tune_for_agents.sh --bench 1200     # 1200 conexões simultâneas na API (saúde)
curl -sk https://127.0.0.1:8766/api/agent/v1/health   # {"status":"ok",...}
```

| Agentes | nginx `limit_req` por IP (r/s, burst) | `limit_conn` por IP | upstream `max_conns`/keepalive | threads / conexões / fila da API | `worker_connections` | `max_connections` (PG) | RAM sugerida | `MemoryMax` do serviço |
|---|---|---|---|---|---|---|---|---|
| **600 (padrão)** | 40 / 600 | 300 | 256 / 64 | 64 / 512 / 1024 | 8192 | 100 | 8 GB | 6G |
| 800 | 50 / 800 | 400 | 512 / 64 | 96 / 768 / 2048 | 12288 | 120 | 12 GB | 8G |
| 1000 | 60 / 1000 | 500 | 512 / 128 | 128 / 1024 / 2048 | 16384 | 150 | 16 GB | 10G |
| 1200 | 70 / 1200 | 600 | 768 / 128 | 160 / 1280 / 4096 | 20480 | 175 | 16–20 GB | 12G |
| 2000 | 120 / 2000 | 1000 | 1024 / 256 | 256 / 2048 / 4096 | 30720 | 250 | 24–32 GB | 20G |
| 2000+ (2500) | 150 / 2500 | 1500 | 1536 / 256 | 384 / 4096 / 8192 | 40960 | 400 | 48 GB+ ou banco à parte | 32G |

- **Por que os limites são por IP e altos:** num escritório atrás de um NAT, todos os agentes chegam pelo mesmo IP público a cada 60 s (600 agentes = 10 pedidos/s no pior caso, mais os pareamentos em lote). Os limites do navegador (`limit_conn 30`, `15r/s`) continuam iguais e agora valem só para `location /` e `/_stcore/health`.
- **Keepalive com a API:** `/api/agent/` usa o upstream `synapse_agent_api` (TLS local, `Connection ""`), evitando um handshake TLS por telemetria.
- **Kernel:** `91-synapse-agents.conf` ajusta `somaxconn`, `tcp_max_syn_backlog`, `netdev_max_backlog`, `fs.file-max`, `nf_conntrack_max` (agentes banidos ficam meses) e `vm.swappiness`.
- **systemd:** drop-in `80-agents.conf` com `SYNAPSE_AGENT_API_WORKERS`, `_MAX_CONNECTIONS`, `_BACKLOG`, `LimitNOFILE` e `MemoryMax`.
- **PostgreSQL/TimescaleDB:** `conf.d/zz-synapse-agents.conf` calcula `shared_buffers` (25% da RAM), `effective_cache_size` (60%), `work_mem`, `maintenance_work_mem`, workers paralelos e `timescaledb.max_background_workers` (16–32) para compressão e retenção. `max_connections` só vale depois de `systemctl restart postgresql` (use `--yes-db` para reiniciar já).
- **Acima de 2000:** mantenha o banco em outro host (ver INSTALACAO §PostgreSQL) e rode o perfil `2000+` no servidor web; a RAM do serviço e o pool do banco escalam juntos.

## 10. Onde ficam os logs do Synapse

Todos os logs do Synapse ficam em **`/var/log/synapse-admin`**, com o dono do serviço (`synapse`), diretório 0750. O diretório é criado pelo `install_protection.sh` e também pela unidade systemd (`LogsDirectory=synapse-admin`). A variável `SYNAPSE_LOG_DIR` troca o diretório; se ele não puder ser gravado (uso local ou Windows), o sistema usa `<pasta do projeto>/logs`.

| Arquivo | Conteúdo | Rotação | Quem lê |
|---|---|---|---|
| `security.log` | eventos de segurança (login, MFA, gateway, limites, agentes) | sozinho, em 5 MiB (`SYNAPSE_SECURITY_LOG_MAX_BYTES`) | fail2ban (jails `synapse-security` e `synapse-agent-auth`) |
| `agent_api.log` | API de agentes (erros, reinícios) | logrotate semanal, 12 arquivos | operador |
| `agent_ingest_errors.log` | erros de ingestão com a referência `ref=` | logrotate semanal | operador |
| `session_cookie_gateway.log` | gateway do cookie de sessão | logrotate semanal | operador |
| `session_control.log` | sessões (anônimo), arquivos `.gz` por mês | 12 meses | operador |

Os logs do nginx continuam em `/var/log/nginx/synapse_access.log` (lido pela jail `synapse-nginx`) e `/var/log/nginx/synapse_error.log`, rotacionados pelo pacote do nginx. O painel e os workers internos escrevem no journald (`journalctl -u synapse-admin`). O log do próprio fail2ban fica em `/var/log/fail2ban.log`.

## 11. Instalador de proteção (`scripts/install_protection.sh`)

```bash
sudo bash scripts/install_protection.sh --dry-run   # mostra tudo sem alterar
sudo bash scripts/install_protection.sh             # modo interativo
```

**Como responder aos menus:** digite apenas o número da opção (ex.: `2`) e Enter; Enter sem número usa o padrão mostrado entre colchetes. O menu imprime a pergunta, as opções e o que foi escolhido (`-> escolhido: ...`), e repete a pergunta se a resposta não for um número válido. Em perguntas de sim/não, `[S/n]` tem padrão sim e `[s/N]` padrão não. Todas as respostas ficam registradas no log (`/root/synapse-protection-<data>.log`).

O administrador escolhe:
1. O modo de acesso: direto (portas 8501, 8766 e 8767, como hoje) ou atrás do nginx na porta 443 (recomendado).
2. No modo proxy: o certificado HTTPS, próprio (`TLS_CERT_PATH`/`TLS_KEY_PATH`, padrão `tls/server.crt`) ou **Let's Encrypt**. Se o certificado ainda não existir (primeiro uso), depois do passo 3 o instalador pergunta **"Certificado TLS não encontrado: criar um autoassinado válido por 365 dias para o primeiro uso?"** (padrão sim), em qualquer modo, inclusive **Let's Encrypt** (o launcher 8501/8767 precisa de um par TLS interno; o nginx não verifica esse certificado no loopback). Ele gera `tls/server.crt`/`tls/server.key` (ou os caminhos de `TLS_CERT_PATH`/`TLS_KEY_PATH`) com RSA 2048/SHA-256, CN = host de `PUBLIC_APP_URL`, SAN `DNS:<host>, DNS:localhost, IP:127.0.0.1, IP:::1` e os IPs da máquina; a chave fica com `chmod 600` e os dois arquivos com o dono do serviço. Certificado existente nunca é sobrescrito. O autoassinado serve só para o primeiro uso (túnel SSH ou rede interna); troque por um certificado válido, ou pelo Let's Encrypt, antes de abrir para a internet. No Let's Encrypt, ele pergunta o domínio, o e-mail de avisos e **"Preparar o Let's Encrypt agora?"** (padrão sim): instala nginx e certbot se faltarem, sobe o nginx só com HTTP na porta 80 (`/etc/nginx/conf.d/00-synapse-acme.conf`), libera a 80 para qualquer origem (é o desafio ACME) e emite o certificado com `certbot certonly --webroot -w /var/www/html -d <domínio>`; o arquivo temporário é removido e o certificado fica em `/etc/letsencrypt/live/<domínio>/`. Se a emissão falhar (DNS não aponta para o servidor ou a 80 não chega), o instalador explica e para. O domínio precisa apontar para este servidor antes. Um gancho de renovação (`/etc/letsencrypt/renewal-hooks/deploy/synapse-nginx-reload.sh`) recarrega o nginx, e a porta 80 continua liberada para todos só por causa da renovação.
3. No modo proxy: se os agentes usam a mesma 443 (`location /api/agent/` → `127.0.0.1:8766`, padrão sim). Aí a porta 8766 sai do firewall, o `.env` recebe `SYNAPSE_AGENT_API_BIND=127.0.0.1` e `SYNAPSE_AGENT_TRUSTED_PROXIES=127.0.0.1` (o IP real do agente vem do `X-Forwarded-For`, só do próprio nginx); senão, o bloco é removido do nginx e a 8766 continua liberada para a rede confiável. Também preenche `PUBLIC_APP_URL`, `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN` e `SESSION_COOKIE_GATEWAY_URL` com `https://<hostname>` quando estiverem vazias.
4. O firewall: **ufw** ou **iptables**. Não há opção de nftables. Com ufw, o fail2ban passa a banir pelo próprio ufw (`banaction = ufw`).
5. A rede confiável (CIDR) que pode acessar o SSH e as portas do Synapse. Ela também entra em `ignoreip` do fail2ban, então nunca é banida.
6. Se instala o fail2ban.
7. Se aplica os ajustes de sysctl.
8. Se aplica o endurecimento do systemd.
9. Se carrega o AppArmor em modo complain.
10. Se reinicia o serviço no final.

O instalador faz backup de tudo em `/root/synapse-protection-backup-<data>/` e grava o log em `/root/synapse-protection-<data>.log`. Na ordem em que aplica:

1. **`.env`:** `SYNAPSE_STREAMLIT_BIND` e `SESSION_COOKIE_GATEWAY_BIND` (e, no proxy, a API do agente e as origens públicas).
2. **Logs:** cria `/var/log/synapse-admin` com o dono do serviço, copia os logs antigos de `<pasta do projeto>/logs` e instala `/etc/logrotate.d/synapse-admin`. Vem antes do fail2ban justamente para que os arquivos existam.
3. **Serviço systemd:** cria `/etc/systemd/system/synapse-admin.service` e `synapse-backup-worker.service` a partir de `systemd/` do pacote, com `User`/`Group` do dono do `.env` e caminhos da pasta do projeto (não depende de `/opt/Synapse`), torna `run_https.sh` executável, faz `daemon-reload` e habilita no boot. Se a unidade já existir e diferir do pacote, ela é mantida (cópia no backup) para não sobrescrever personalização.
4. **nginx** (modo proxy), 5. **firewall**, 6. **fail2ban** (cria antes todos os `logpath` das jails que ainda não existem; sem eles o fail2ban com backend polling recusa iniciar; depois confere se subiu), 7. **sysctl**, 8. **endurecimento systemd** (drop-ins, só para unidades instaladas; o `/opt/Synapse` deles é trocado pela pasta real e o instalador cria `<pasta do projeto>/.streamlit-home`, dono do serviço, 0700), 9. **AppArmor** e, por fim, **reinicia** (ou inicia, se estava parado) o `synapse-admin.service` e confere se 8501, 8766 e 8767 estão escutando (no modo proxy, 8501 e 8767 só em `127.0.0.1`, o que é normal; nginx ativo).

Na opção iptables, ele usa uma chain própria, `SYNAPSE_PROTECT`, sem alterar as regras existentes. As regras cujo módulo de kernel não existe são ignoradas com aviso. No modo proxy, se `nginx -t` falhar (ou a emissão do Let's Encrypt não der certo), a configuração anterior é restaurada, o `.env` volta para os binds `0.0.0.0` e o modo direto continua funcionando.

**Atenção ao SSH e aos agentes remotos:** no modo direto, as portas 22, 8501, 8766 e 8767 ficam liberadas somente para o `LAN_CIDR` (o instalador avisa isso ao pedir a rede). Se o administrador acessa o servidor por um IP fora dessa rede, ou se há agentes de clientes fora dela, informe um CIDR que os inclua ou use o modo proxy (agentes na 443). Nesse caso, Ctrl+C antes de "Aplicar agora?" não altera nada.

**Persistência após reiniciar o servidor:**
- **ufw:** o próprio serviço do ufw (`ufw.service`) reaplica as regras a cada boot.
- **iptables:** o instalador grava `/etc/iptables/rules.v4` e, se existir, também executa `netfilter-persistent save`. Além disso, cria e habilita `synapse-firewall.service`, uma unidade própria que roda `iptables-restore < /etc/iptables/rules.v4` antes da rede subir (`Before=network-pre.target`). Assim as regras voltam mesmo sem o pacote `iptables-persistent`. Conferir com `systemctl is-enabled synapse-firewall` e `sudo iptables -L SYNAPSE_PROTECT -n`. Ao rodar o instalador de novo, a chain é recriada do zero, sem regras duplicadas.
- **fail2ban:** o serviço reaplica no boot os IPs banidos que ainda não expiraram.

### Como desfazer

Restaure os arquivos de `/root/synapse-protection-backup-<data>` nos caminhos originais e execute `systemctl daemon-reload && systemctl restart synapse-admin fail2ban nginx`. Para o iptables:

```bash
sudo iptables -D INPUT -j SYNAPSE_PROTECT
sudo iptables -F SYNAPSE_PROTECT
sudo iptables -X SYNAPSE_PROTECT
```

## 12. Auditoria do servidor (`scripts/server_security_audit.py`)

O script é somente leitura. Execute como root no servidor:

```bash
sudo .venv/bin/python scripts/server_security_audit.py --host controle.vagner.local
sudo .venv/bin/python scripts/server_security_audit.py --host controle.vagner.local --json > audit.json
```

O que ele verifica:
- Versão do SO.
- Portas em escuta e o processo de cada uma.
- Firewall (ufw ou iptables).
- fail2ban e suas jails.
- sysctl.
- Drop-ins systemd, via `systemd-analyze security`.
- Permissões do `.env`, das chaves e dos logs.
- Configuração do SSH (login de root e senha).
- PostgreSQL (versão, `listen_addresses` e `pg_hba`).
- `.env` (origens e chaves).
- TLS mínimo e validade do certificado.
- Cabeçalhos HTTP.

Cada item aparece como OK, AVISO ou CRÍTICO.

## 13. Checklist pós-instalação

- [ ] `curl -skI https://<host>/` mostra `strict-transport-security`, `x-content-type-options`, `x-frame-options` e `content-security-policy`.
- [ ] `openssl s_client -connect <host>:8501 -tls1` falha (TLS 1.0 recusado).
- [ ] `sudo fail2ban-client status synapse-security` lista IPs banidos após erros de senha.
- [ ] `sudo ufw status verbose` (ou `sudo iptables -L SYNAPSE_PROTECT -n -v`) mostra apenas as portas escolhidas.
- [ ] Com iptables: `systemctl is-enabled synapse-firewall` mostra `enabled` e `systemctl is-active synapse-firewall` mostra `active` (depois de um reboot, as regras continuam carregadas).
- [ ] `systemctl show synapse-admin -p NoNewPrivileges -p ProtectSystem` mostra `yes` e `strict`.
- [ ] `ss -ltn | grep -E ':(8501|8766|8767)\b'` mostra as três portas (no modo proxy, 8501 e 8767 em `127.0.0.1`); `systemctl show synapse-admin -p Environment` mostra `HOME=<pasta do projeto>`.
- [ ] No modo proxy, `https://<PUBLIC_APP_URL>/` abre o painel e `curl -skI https://<IP-do-servidor>/` responde 421 (endereço não aceito).
- [ ] `systemctl is-enabled synapse-admin` mostra `enabled` e `systemctl is-active synapse-admin fail2ban` mostra `active` para os dois.
- [ ] Let's Encrypt: `sudo certbot certificates` mostra o domínio e `systemctl list-timers | grep certbot` mostra a renovação agendada.
- [ ] `journalctl -u synapse-admin -n 50` não mostra erros após o reinício.
- [ ] `sudo ls -l /var/log/synapse-admin` mostra `security.log` e `agent_api.log` com dono `synapse` e modo 0600, e o diretório 0750.
- [ ] `sudo grep '^logpath' /etc/fail2ban/jail.d/synapse.local` mostra `/var/log/synapse-admin/security.log` nas duas jails do Synapse.
- [ ] A auditoria do servidor não traz itens CRÍTICO.
- [ ] Os agentes reconectam (`synapse-agent status`) e a telemetria não retorna HTTP 500.

## 14. O que depende do administrador ou do provedor

- DDoS volumétrico: proteção do provedor ou Cloudflare.
- Exposição à internet: o padrão seguro é o acesso pela rede local ou VPN. Para expor, use o modo nginx, o firewall e o fail2ban.
- Chaves e senhas: `APP_ENCRYPTION_KEY` forte e guardada fora do servidor, troca da senha do administrador e MFA.
- Atualizações do SO e das dependências (`apt upgrade` e `pip install -r requirements.txt --upgrade`).

## 15. Arquivos novos e alterados nesta revisão

- **Streamlit e sessão:** `streamlit_security.py`, `run_streamlit_hardened.py`, `security_events.py`, `run_https.sh`, `session_cookie_gateway.py`.
- **`app.py`:** registro dos eventos de segurança no login e no MFA.
- **`agent_api.py`:** correções 1, 3, 5 e 7, limites configuráveis, registro de eventos para o fail2ban e duração de cada requisição.
- **`telemetry.py`:** correção 2 (BIGINT), token de pareamento com tamanho máximo e filtro por expiração, limite de salto de sequência.
- **`monitoring_ui.py`:** atribuição de scripts só por administrador global.
- **Agente Go:** `synapse-agent/internal/transport/client.go` e `internal/daemon/service.go` (correções 4 e 6).
- **Configurações do sistema:** `deploy/nginx/`, `deploy/fail2ban/`, `deploy/sysctl/`, `deploy/systemd/` e `deploy/apparmor/`.
- **Scripts:** `scripts/install_protection.sh`, `scripts/server_security_audit.py` e `scripts/agent_load_test.py`.
- **Logs (1.6.42):** `log_paths.py` (novo), `security_events.py`, `agent_api.py`, `session_logging.py`, `app.py` (caminho da sessão), `run_https.sh`, `systemd/*.service` (`LogsDirectory`), `deploy/fail2ban/jail.d/synapse.local` e `deploy/logrotate/synapse-admin` (novo).
