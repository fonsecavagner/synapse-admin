# Arquivos de defesa do servidor

Arquivos de configuração do sistema operacional usados por `scripts/install_protection.sh`. O instalador copia cada um para o caminho indicado, com backup prévio em `/root/synapse-protection-backup-<data>/`. A atualização depois de cada versão nova é feita por `scripts/update_protection.sh` (mantém as decisões locais e o timer diário `synapse-protection-update.timer`). A explicação completa está em [docs/SEGURANCA_SERVIDOR_ANTIATAQUES.md](../docs/SEGURANCA_SERVIDOR_ANTIATAQUES.md).

| Arquivo | Destino no servidor | Função |
|---|---|---|
| `nginx/synapse-admin.conf` | `/etc/nginx/sites-available/synapse-admin.conf` | Proxy reverso TLS 1.3/1.2 na porta 443, limite de requisições e conexões por IP (navegador e agentes em zonas separadas; perfil padrão 600 agentes), timeouts anti-slowloris, log da porta 80 para o fail2ban, `if ($synapse_probe) return 444` nas portas 80, 443 e 443 padrão, bloqueio de sondagens, desafio ACME (Let's Encrypt) na porta 80 e `location /api/agent/` para os agentes na 443 (bloco removido pelo instalador quando os agentes usam a 8766) |
| `nginx/synapse-http.conf` | `/etc/nginx/sites-available/synapse-http.conf` | Redireciona HTTP (80) para HTTPS e responde ao desafio ACME |
| `nginx/synapse-proxy.conf` | `/etc/nginx/conf.d/synapse-proxy.conf` | Zonas `limit_req_zone`/`limit_conn_zone` compartilhadas |
| `fail2ban/filter.d/synapse-security.conf` | `/etc/fail2ban/filter.d/` | Filtro de `/var/log/synapse-admin/security.log` (falhas de login, MFA, gateway e limites do painel); eventos de agente ficam fora dele |
| `fail2ban/filter.d/synapse-agent.conf` | `/etc/fail2ban/filter.d/` | Eventos `agent_auth_failure`/`agent_rate_limited` de `/var/log/synapse-admin/security.log`, lidos pela jail `synapse-agent-auth` (limite maior, 20 em 10 min) |
| `fail2ban/filter.d/synapse-nginx.conf` | `/etc/fail2ban/filter.d/` | Filtro do access log do nginx (400/403/404/405/421/429/444), lendo as portas 443 e 80 |
| `fail2ban/filter.d/synapse-exploit.conf` | `/etc/fail2ban/filter.d/` | Caminhos de outros produtos/exploits (`@fs`, `_next`, `.git`, `.php`, `actuator`...): 2 em 10 min = 1 semana, todas as portas |
| `fail2ban/filter.d/synapse-scan.conf` | `/etc/fail2ban/filter.d/` | Protocolo errado ou método não usado (TLS na 80, `CONNECT`, `MGLNDD_`, `http://` absoluto, PUT/TRACE...): 2 em 1 h = 1 semana |
| `fail2ban/jail.d/synapse.local` | `/etc/fail2ban/jail.d/` | Jails `synapse-security`, `synapse-agent-auth`, `synapse-nginx`, `synapse-exploit`, `synapse-scan`, `sshd` e `recidive` (regras por comportamento, lendo as portas 443 e 80); o instalador ajusta `ignoreip` (rede confiável) e `banaction` (ufw quando o firewall for ufw) |
| `logrotate/synapse-admin` | `/etc/logrotate.d/synapse-admin` | Rotação semanal (12 arquivos) de `agent_api.log`, `agent_ingest_errors.log` e `session_cookie_gateway.log` em `/var/log/synapse-admin`; `security.log` roda sozinho (5 MiB) e `session_control.log` é arquivado por mês |
| `sysctl/90-synapse-hardening.conf` | `/etc/sysctl.d/` | SYN cookies, backlog, anti-spoofing, `kptr_restrict`, `dmesg_restrict`, `ptrace_scope` |
| `systemd/synapse-admin.service.d/90-hardening.conf` | `/etc/systemd/system/synapse-admin.service.d/` | Usuário sem privilégios, `NoNewPrivileges`, `ProtectSystem=strict`, syscalls restritas, `MemoryDenyWriteExecute`, limites de memória, CPU e tasks |
| `systemd/synapse-backup-worker.service.d/90-hardening.conf` | `/etc/systemd/system/synapse-backup-worker.service.d/` | O mesmo endurecimento para o worker de backup |
| `apparmor/opt.Synapse.app.py` | `/etc/apparmor.d/` | Perfil AppArmor (modo complain por padrão) |
