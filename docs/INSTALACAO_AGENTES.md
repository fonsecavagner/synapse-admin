# Instalação dos Agentes de Monitoramento (`synapse-agent`)

O **Synapse Agent** é o agente oficial multiplataforma do Synapse Admin, escrito em **Go** e compilado como um **binário estático único (`CGO_ENABLED=0`)**. Ele opera em modo **push**: o agente sempre inicia a conexão de saída para a API do servidor Synapse Admin (porta padrão `8766`), usando criptografia assimétrica individual por máquina (`X25519 + Ed25519 + HKDF-SHA256 + AES-256-GCM`) e autenticação mútua.

> **Versão 1.6.3 (agente) e servidor 1.6.16.** Corrige o `HTTP 500 internal_error` da telemetria (visto no primeiro pareamento do agente Windows): caracteres de controle (NUL) vindos do sistema são removidos antes da gravação, blocos opcionais (SCA, VULN, inventário de hardware, logs de segurança, SNMP, poda) rodam em savepoints e não derrubam mais a telemetria, e o esquema de telemetria é reconciliado no início do servidor (colunas ausentes e contadores INTEGER→BIGINT). Desde a versão atual, consulte `/var/log/synapse-admin/agent_ingest_errors.log`; `SYNAPSE_LOG_DIR` altera o diretório e falhas de escrita usam os fallbacks do aplicativo. A `ref` aparece na mensagem do agente. Também força UTF-8 nas coletas PowerShell do Windows.

> **Versão 1.6.4 (agente) e servidor 1.6.17.** O check **Synapse: Windows Antivirus** passa a detectar, além do Microsoft Defender, **Sophos, Bitdefender, Kaspersky, ESET, CrowdStrike (Falcon) e SentinelOne**, consultando o Security Center (`root/SecurityCenter2`), programas instalados (registro), serviços e processos em execução; o resumo lista os produtos ativos, os parados e a idade das assinaturas, e o item fica **CRIT** quando nenhum antivírus/EDR está ativo. Corrige também o **falso CRIT de Windows Update** ("Windows Update pendentes: 0 … métricas fora do limite: updates_pending=0 (crítico ≤ 0), reboot_required=0 (crítico ≥ 0)"): a tabela de itens mostrava `0` em limiares vazios e, ao salvar, esses zeros viravam regras; agora limiar superior vale como **≥** e limiar mínimo como **≤** (direção enviada pelo agente com o prefixo `~`, ex. `av_enabled=1;~0;~0`), zeros gravados por engano são ignorados e células vazias significam **sem limiar**. Veja a seção **Limiares por item (WARN/CRIT)** abaixo.

> **Versão 1.6.5 (agente) e servidor 1.6.18.** Corrige o **falso "Logs de segurança indisponíveis: falha de leitura ou permissão"** no Windows: o `Get-WinEvent -FilterHashtable` gera erro terminante quando **não há eventos** no período (o caso normal de uma máquina sem logons falhos) e quando o log `Microsoft-Windows-Windows Defender/Operational` não existe; o check tratava qualquer erro como falha. Agora "nenhum evento" conta como 0, o log do Defender ausente aparece como "Defender: log ausente" e, quando o erro for de fato de permissão, a mensagem mostra o motivo ("— sem permissão para ler o Event Log Security…"). Veja a seção **Problemas comuns**.

> **Versão 1.6.2 (agente).** Log local do serviço: quando o agente roda como serviço (sem console), ele grava `agent.log` ao lado do `config.json` (`C:\ProgramData\SynapseAgent\agent.log` no Windows, `/etc/synapse-agent/agent.log` no Linux, `/Library/Application Support/SynapseAgent/agent.log` no macOS), com 5 MiB por arquivo e 3 backups. `synapse-agent status` mostra o caminho e as 12 últimas linhas do log. Atualize os agentes com **Solicitar atualização segura** ou **Atualizar todos os agentes**.
>
> **Versão 1.6.1 (agente).** `install-service` agora é idempotente: em máquina já pareada, quando o serviço **SynapseAgent** já existe (Windows/SCM ou systemd), o comando informa que o serviço foi mantido em vez de falhar. Isso permite refazer o pareamento (revogar e refazer negociação) com `stop-service` › `enroll` › `install-service` › `start-service`. Atualize os agentes com **Solicitar atualização segura** ou **Atualizar todos os agentes**.
>
> **Versão 1.6.0.** Verificações de SSH com valor efetivo: o SCA (`LNX-5.1.9`, `LNX-5.1.7` etc.) e o plugin **Synapse: SSHD Config** passam a resolver `Include` (expansão em ordem, caminhos relativos a `/etc/ssh`) e blocos `Match` (ignorados para o valor global; vale o primeiro valor encontrado). Máquinas que exibiam `Include/Match não resolvido` voltam a PASS/FAIL conforme o valor global após atualizar o agente para 1.6.0 (**Solicitar atualização segura** ou **Atualizar todos os agentes**). > **Versão 1.5.0.** Discos monitorados via SMART escolhidos pelo administrador: no painel do agente (**Monitoração › Agentes, Chaves e SNMP** › **Agentes configurados** › escolher cliente e agente) há o menu **Discos monitorados via SMART (saúde, temperatura e setores)**. O servidor envia a seleção (`smart_devices`) na política e o agente 1.5.0 coleta **somente os discos marcados**. Cada disco marcado vira o item `SMART [disco]` na monitoração (saúde, temperatura, setores pendentes/realocados/não corrigíveis e desgaste); desmarcar remove o item. Ver a seção **6.3 Discos monitorados via SMART** abaixo. > **Versão 1.4.2.** A partir desta versão o serviço do agente é instalado blindado: no **Linux**, a unidade systemd `SynapseAgent.service` roda com capacidades mínimas, `ProtectSystem=strict`, `NoNewPrivileges` e escrita só nos diretórios do agente; no **Windows**, o serviço recebe DACL restrita (somente SYSTEM/Administradores), início automático atrasado, recuperação por falha e pastas com permissões protegidas. Veja a seção **Blindagem do serviço do agente** abaixo. > **Versão 1.4.1.** Esta versão traz o SCA com múltiplos perfis (CIS, SSG, STIG e HardeningKitty selecionados pelo servidor conforme o sistema operacional e a categoria da máquina), política SCA com hash (`unchanged` evita reenvio de regras), inventário somente leitura de pacotes (`dpkg`, `rpm`, `apk`) para detecção de vulnerabilidades conhecidas (CVE) os comandos `synapse-agent sca results|rules|run` e a **janela horária** da coleta (ex.: só entre 01:00 e 05:00, no horário local do host). As máquinas devem ser atualizadas por **Solicitar atualização segura** ou **Atualizar todos os agentes** para receber as novas verificações.

---

## 1. Pré-requisitos de software na máquina cliente

Como o agente é um binário estático autossuficiente, **não é necessário instalar Go, Java, .NET, Node.js nem bibliotecas externas** no cliente.

### 1.1 Pré-requisitos obrigatórios

- **Sistema operacional suportado:**
  - Linux (`amd64` ou `arm64`)
  - Windows 10/11 ou Windows Server 2012 R2+ (`amd64`)
  - FreeBSD (`amd64` ou `arm64`)
  - OpenBSD (`amd64`)
  - macOS (`amd64` ou `arm64`)
- **Privilégio administrativo na instalação:** `root`/`sudo` (Linux, BSD e macOS) ou PowerShell como **Administrador** (Windows), para registrar o serviço nativo e consultar serviços, logs e hardware do sistema.
- **Saída de rede até o servidor:** acesso TCP de saída HTTPS da máquina cliente até `<URL-do-servidor>:8766` (ou a porta configurada em `SYNAPSE_AGENT_API_PORT`). **Nenhuma porta de entrada precisa ser aberta no cliente.**
- **Relógio sincronizado:** diferença máxima de ±5 minutos entre cliente e servidor (exigência da proteção criptográfica anti-replay).
- **Espaço em disco:** aproximadamente 15 MB livres.

Com apenas esses requisitos, o agente já coleta automaticamente CPU, RAM/swap, partições de disco, rede RX/TX, conexões TCP, serviços nativos, top processos, inventário de hardware, SNMP `v1`/`v2c`/`v3` (quando coletor) e as 5 checagens nativas em Go (`NTP / Clock Sync`, `Docker Containers`, `OS Updates & Reboot`, `Security Logs` e `Filesystem Inodes & Mounts`).

### 1.2 Interpretadores para os 77 checks embarcados por plataforma

Quase todos os checks usam interpretadores que **já acompanham o próprio sistema operacional**. Se um interpretador opcional não estiver instalado, o agente **não falha**: apenas ignora silenciosamente os scripts que dependem dele.

| Plataforma | Interpretadores nativos (já no SO) | Interpretador opcional | O que depende do opcional |
|---|---|---|---|
| **Linux** | `sh`, `bash` | `python3` (recomendado; já vem na maioria das distros) | 12 checks multiplataforma (Apache, Nginx, PostgreSQL, MySQL/MariaDB, Redis, MongoDB, DNS, JVM Jolokia, Crash Files, Logwatch, Sockets TCP, Gateway Latency) + `isc_dhcpd.py` e `docker_engine.py`. |
| **Windows** | `powershell.exe`, `cscript.exe` (WSH), `cmd.exe` | `python` (opcional) | Apenas os 12 checks multiplataforma `.py`, caso queira monitorar Apache/Nginx/PostgreSQL/Redis/MongoDB/DNS no Windows. Todos os 22 checks nativos de Windows rodam sem Python. |
| **FreeBSD / OpenBSD / macOS** | `sh` | `python3` (opcional) | Apenas os 12 checks multiplataforma `.py`. Todos os 12 checks BSD/macOS rodam com `sh` nativo. |

### 1.3 Utilitários opcionais de hardware

Checks específicos de hardware só emitem resultados quando a ferramenta de diagnóstico está instalada na máquina. Se não existir, o check sai silenciosamente sem gerar alerta:
- `smartmontools` (`smartctl`): **necessário para o SMART por disco (agente 1.5.0)** em Linux/BSD (`apt install smartmontools`, `dnf install smartmontools`, `apk add smartmontools`, `pkg install smartmontools`). Sem ele, os discos marcados aparecem como `SMART [disco]` em **UNKNOWN** com a mensagem "smartctl não instalado". No Windows o agente 1.5.0 usa o cmdlet nativo `Get-PhysicalDisk`/`Get-StorageReliabilityCounter` (sem instalar nada).
- `ipmitool`: sensores IPMI em servidores físicos Linux.
- `storcli` / `megacli` / `omreport`: controladoras RAID de hardware e Dell OpenManage.
- `nvidia-smi`: saúde e temperatura de GPUs NVIDIA.
- `socat` ou `nc`: estatísticas de HAProxy via socket em BSD.

---

## 2. Binários disponíveis em `synapse-agent/dist/`

| Sistema Operacional | Arquitetura | Arquivo do binário |
|---|---|---|
| Linux | x86_64 (`amd64`) | `synapse-agent-linux-amd64` |
| Linux | ARM64 (`arm64`) | `synapse-agent-linux-arm64` |
| Windows | x86_64 (`amd64`) | `synapse-agent-windows-amd64.exe` |
| Windows | ARM64 (`arm64`) | `synapse-agent-windows-arm64.exe` |
| FreeBSD | x86_64 (`amd64`) | `synapse-agent-freebsd-amd64` |
| FreeBSD | ARM64 (`arm64`) | `synapse-agent-freebsd-arm64` |
| OpenBSD | x86_64 (`amd64`) | `synapse-agent-openbsd-amd64` |
| macOS (Intel) | x86_64 (`amd64`) | `synapse-agent-darwin-amd64` |
| macOS (Apple Silicon) | ARM64 (`arm64`) | `synapse-agent-darwin-arm64` |

Para recompilar todos os binários a partir do código-fonte, use Go 1.27.5 ou superior, conforme `synapse-agent/go.mod`:

```bash
cd synapse-agent
make test
make build-all
```

O alvo `build-all` gera também `dist/release-manifest.json`, com versão, tamanho e SHA-256 por plataforma. Para publicar atualização automática, copie os binários e o manifesto completos para `synapse-agent/dist/` no servidor (ou para o diretório definido em `SYNAPSE_AGENT_UPDATE_DIR`) e reinicie a API de agentes para recarregar o manifesto. A API expõe somente os assets declarados e validados; ela não publica configuração, chaves ou código-fonte.

---

## 3. Passo comum no servidor antes de instalar em qualquer SO

Antes de instalar na máquina cliente, prepare o cadastro no servidor Synapse Admin:

1. No `.env` do servidor, confirme que `SYNAPSE_AGENT_API_ENABLED=1` e `SYNAPSE_AGENT_API_BIND=0.0.0.0` (e reinicie o servidor se alterou).
2. Libere a porta `8766/tcp` no firewall do servidor para as redes/VPN dos clientes.
3. Em **Cadastrar → Máquinas**, certifique-se de que a máquina existe e marque o modo de monitoramento como **Monitorada via Agente Synapse (Go)** (ou marque também como **Agente Coletor SNMP** se ela for consultar switches/firewalls/impressoras daquela rede).
4. Em **Monitoração → Administração → Agentes, chaves e SNMP**, escolha cliente e agente e use **Parear agente de monitoração ou SNMP**. Copie o **token único** exibido (ele expira automaticamente após o prazo configurado e só pode ser usado uma vez).

Depois de instalado, um administrador pode selecionar o host na mesma aba e usar **Solicitar atualização segura**. A ação aparece somente para agentes ativos, conectados recentemente e com asset compatível no manifesto; requer confirmação na interface. Para frotas inteiras, o administrador usa **Atualizar todos os agentes**, logo abaixo do filtro global de cliente da Monitoração e ao lado da caixa de confirmação: o lote inclui todos os agentes elegíveis do cliente escolhido (ou de todos os clientes acessíveis). Cada máquina passa pelas mesmas verificações da atualização individual; agentes offline, inativos, sem binário para a plataforma, já na versão publicada ou com pedido pendente ficam de fora e são listados com o motivo. O resultado por máquina é mostrado na tela e registrado na auditoria como `REQUEST_AGENT_UPDATE_BULK`. O agente valida a política assinada, o caminho fixo, tamanho e SHA-256 do binário. A atualização substitui apenas o executável e conserva `config.json`, identidade e chaves. O pedido pode ser cancelado antes do próximo contato.

### Buffer local e limite de offline

Se a API ficar indisponível, cada coleta é gravada primeiro em `telemetry-spool/` junto ao `config.json`, cifrada com AES-256-GCM e protegida pelas permissões da conta de serviço. Ao reconectar, o agente envia a fila na ordem de coleta; `collected_at` original é preservado e o banco mantém a série histórica. Registros só são removidos depois de uma resposta autenticada e da gravação local da sequência/configuração atual. Um identificador estável por amostra permite repetir com segurança o envio quando a resposta se perde após o servidor gravar os dados.

Não apague nem copie separadamente os arquivos da fila ou `.spool-key`: perder a chave torna as amostras pendentes irrecuperáveis. A fila pode crescer durante interrupções longas; monitore o espaço livre na partição do agente. No painel, **Offline após (minutos)** aceita valores a partir de 1 minuto; um novo envio válido reativa o agente como online mesmo após esse limite.

### Sobre certificado TLS no pareamento (`--ca-cert` vs `--insecure`)

- **Certificado confiável (Let's Encrypt / CA pública):** não precisa de flag extra.
- **CA corporativa interna:** copie o arquivo PEM da CA para o cliente e informe `--ca-cert /caminho/da/ca.pem`.
- **Certificado autoassinado gerado pelo próprio Synapse Admin:** informe `--ca-cert /caminho/para/server.crt` para confiar explicitamente no certificado; a validação TLS não pode ser desativada.

### Agente atrás de proxy reverso (nginx) e certificados

O agente **sempre exige HTTPS** e valida o certificado como um cliente TLS comum: a cadeia precisa chegar a uma CA de confiança do sistema operacional e o nome do certificado precisa ser igual ao nome usado em `server_url`. A opção `--insecure` foi removida; `--ca-cert` apenas acrescenta uma CA interna ou um certificado autoassinado à confiança.

| Cenário | Endereço usado pelo agente | Certificado que o agente valida |
|---|---|---|
| A. Direto na API de agentes (porta `8766`, padrão) | `https://monitor.suaempresa.com:8766` | O certificado configurado em `TLS_CERT_PATH`/`TLS_KEY_PATH` do servidor (padrão `tls/server.crt`). Let's Encrypt serve, desde que o arquivo use a cadeia completa (`fullchain.pem`) |
| B. Através do nginx (mesma porta 443 do painel) | `https://monitor.suaempresa.com` (sem porta) | O certificado do nginx, porque é o nginx que encerra o TLS |
| Domínio interno (`*.local`, `*.lan`) | igual a A ou B | Let's Encrypt não emite para domínios internos: use uma CA interna (ex.: `step-ca`, `mkcert`) ou certificado autoassinado com `--ca-cert` no agente |

**Recomendado em produção:** cenário B, com domínio público e Let's Encrypt. Não é preciso certificado próprio na 8766, a porta pode ficar fechada para fora e o agente usa a mesma porta 443. O `scripts/install_protection.sh` já pergunta se os agentes ficam na 443 (removendo a 8766 do firewall, com `SYNAPSE_AGENT_API_BIND=127.0.0.1` e `SYNAPSE_AGENT_TRUSTED_PROXIES=127.0.0.1`) e qual certificado usar (próprio ou Let's Encrypt, com o desafio ACME na porta 80 e recarga do nginx na renovação). O bloco que ele instala (equivalente ao exemplo abaixo):

```nginx
server {
    listen 443 ssl;
    server_name monitor.suaempresa.com;
    ssl_certificate     /etc/letsencrypt/live/monitor.suaempresa.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/monitor.suaempresa.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    location /api/agent/ {
        proxy_pass https://127.0.0.1:8766;
        proxy_ssl_verify off;                 # trecho local nginx -> API
        proxy_set_header X-Forwarded-For $remote_addr;
        client_max_body_size 4m;              # a API aceita 2 MiB por envio
        proxy_read_timeout 60s;
    }
    # location / e /gateway para o painel web, como já configurado
}
```

Todos os endpoints do agente ficam sob `/api/agent/v1/` (pareamento, envio de telemetria e download de atualização), por isso o encaminhamento funciona sem mudanças no agente. No servidor, defina `SYNAPSE_AGENT_TRUSTED_PROXIES=127.0.0.1` para que o IP real da máquina seja registrado a partir de `X-Forwarded-For`; fora desse endereço confiável o cabeçalho é ignorado. Não aplique login por cookie nesse `location`.

**Cuidados:** use em `server_url` exatamente o nome do certificado (um IP falha porque o certificado não tem SAN de IP); mantenha `client_max_body_size` em 16 MB ou mais; se escolher o cenário A, configure a API com o certificado correto (`TLS_CERT_PATH`, `TLS_KEY_PATH`) e o bind acessível (`SYNAPSE_AGENT_API_BIND`). A carga continua cifrada ponta a ponta (`X25519 + Ed25519 + AES-256-GCM`) e assinada por máquina; o TLS protege apenas o canal.

---

## 4. Instalação passo a passo por sistema operacional

### 4.1 Linux (`systemd`)

#### Opção A — Script interativo (recomendado)

Copie o binário (`synapse-agent-linux-amd64` ou `arm64`) e `synapse-agent/scripts/install_linux.sh` para o host Linux e execute:

```bash
chmod +x install_linux.sh synapse-agent-linux-amd64
sudo ./install_linux.sh ./synapse-agent-linux-amd64
```

O script pergunta a URL do servidor (ex.: `https://monitor.suaempresa.com:8766`), o token único, o intervalo (`1 min`, `2 min`, `3 min` ou `5 min`; o intervalo mínimo aceito é 1 minuto), a opção de certificado TLS, realiza o pareamento (`enroll`) e registra/inicia o serviço systemd **`SynapseAgent.service`**.

#### Opção B — Instalação manual (automação / Ansible / SSH)

```bash
sudo install -m 0755 ./synapse-agent-linux-amd64 /usr/local/bin/synapse-agent
sudo mkdir -p /etc/synapse-agent && sudo chmod 0700 /etc/synapse-agent

sudo /usr/local/bin/synapse-agent enroll \
  --server "https://SEU_SERVIDOR:8766" \
  --token "SEU_TOKEN_UNICO" \
  --interval 60 \
  --config /etc/synapse-agent/config.json \
  --ca-cert /etc/synapse-agent/server.crt   # omita se usar uma CA pública já confiável

sudo /usr/local/bin/synapse-agent install-service --config /etc/synapse-agent/config.json
sudo /usr/local/bin/synapse-agent start-service --config /etc/synapse-agent/config.json
```

Verificação no Linux:

```bash
sudo systemctl status SynapseAgent.service
sudo /usr/local/bin/synapse-agent status --config /etc/synapse-agent/config.json
sudo journalctl -u SynapseAgent.service -n 50 --no-pager
```

---

### 4.2 Windows (Windows Service)

Abra o **PowerShell como Administrador**.

#### Opção A — Script PowerShell interativo ou parametrizado (recomendado)

```powershell
# Modo interativo
.\install_windows.ps1 -BinaryPath .\synapse-agent-windows-amd64.exe

# Modo não-interativo (exemplo com certificado confiável)
.\install_windows.ps1 `
  -BinaryPath .\synapse-agent-windows-amd64.exe `
  -ServerUrl "https://SEU_SERVIDOR:8766" `
  -Token "SEU_TOKEN_UNICO" `
  -Interval 60

# Com certificado autoassinado ou CA interna (use -CaCert; -Insecure foi removido)
.\install_windows.ps1 `
  -BinaryPath .\synapse-agent-windows-amd64.exe `
  -ServerUrl "https://SEU_SERVIDOR:8766" `
  -Token "SEU_TOKEN_UNICO" `
  -Interval 60 `
  -CaCert "C:\ProgramData\SynapseAgent\server.crt"
```

#### Opção B — Instalação manual

```powershell
New-Item -ItemType Directory -Force -Path "$env:ProgramFiles\SynapseAgent", "$env:ProgramData\SynapseAgent" | Out-Null
Copy-Item -Force .\synapse-agent-windows-amd64.exe "$env:ProgramFiles\SynapseAgent\synapse-agent.exe"

& "$env:ProgramFiles\SynapseAgent\synapse-agent.exe" enroll `
  --server "https://SEU_SERVIDOR:8766" `
  --token "SEU_TOKEN_UNICO" `
  --interval 60 `
  --config "$env:ProgramData\SynapseAgent\config.json"

& "$env:ProgramFiles\SynapseAgent\synapse-agent.exe" install-service --config "$env:ProgramData\SynapseAgent\config.json"
& "$env:ProgramFiles\SynapseAgent\synapse-agent.exe" start-service --config "$env:ProgramData\SynapseAgent\config.json"
```

Verificação no Windows:

```powershell
Get-Service SynapseAgent
& "$env:ProgramFiles\SynapseAgent\synapse-agent.exe" status --config "$env:ProgramData\SynapseAgent\config.json"
```

---

### 4.3 FreeBSD (`rc.d`)

Copie `synapse-agent-freebsd-amd64` (ou `arm64`) para o servidor FreeBSD e execute como `root`:

```sh
install -m 0755 ./synapse-agent-freebsd-amd64 /usr/local/bin/synapse-agent
mkdir -p /usr/local/etc/synapse-agent
chmod 0700 /usr/local/etc/synapse-agent

/usr/local/bin/synapse-agent enroll \
  --server "https://SEU_SERVIDOR:8766" \
  --token "SEU_TOKEN_UNICO" \
  --interval 60 \
  --config /usr/local/etc/synapse-agent/config.json
```

O serviço nativo instalado pelo agente no FreeBSD chama-se **`SynapseAgent`**. Se criar manualmente o script rc.d abaixo, use o mesmo nome no arquivo e nas variáveis:

```sh
#!/bin/sh
# PROVIDE: SynapseAgent
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="SynapseAgent"
rcvar="SynapseAgent_enable"
pidfile="/var/run/${name}.pid"
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f -T synapse-agent /usr/local/bin/synapse-agent run --config /usr/local/etc/synapse-agent/config.json"

load_rc_config $name
: ${SynapseAgent_enable:="NO"}
run_rc_command "$1"
```

Habilite e inicie o serviço:

```sh
chmod 0755 /usr/local/etc/rc.d/SynapseAgent
sysrc SynapseAgent_enable="YES"
service SynapseAgent start
service SynapseAgent status
```

---

### 4.4 OpenBSD (`rc.d`)

Copie `synapse-agent-openbsd-amd64` para o host OpenBSD e execute como `root`:

```sh
install -m 0755 ./synapse-agent-openbsd-amd64 /usr/local/bin/synapse-agent
mkdir -p /etc/synapse-agent
chmod 0700 /etc/synapse-agent

/usr/local/bin/synapse-agent enroll \
  --server "https://SEU_SERVIDOR:8766" \
  --token "SEU_TOKEN_UNICO" \
  --interval 60 \
  --config /etc/synapse-agent/config.json
```

No OpenBSD, o nome do serviço rc.d manual é **`synapse_agent`**. Ele é diferente do identificador `SynapseAgent` usado no Linux, Windows, FreeBSD e macOS:

```sh
#!/bin/ksh
daemon="/usr/local/bin/synapse-agent"
daemon_flags="run --config /etc/synapse-agent/config.json"
rc_bg=YES
rc_reload=NO

. /etc/rc.d/rc.subr
rc_cmd $1
```

Habilite e inicie o serviço:

```sh
chmod 0755 /etc/rc.d/synapse_agent
rcctl enable synapse_agent
rcctl start synapse_agent
rcctl check synapse_agent
```

---

### 4.5 macOS (`launchd`)

Copie `synapse-agent-darwin-arm64` (Apple Silicon) ou `synapse-agent-darwin-amd64` (Intel) e `install_macos.sh`:

```bash
chmod +x install_macos.sh synapse-agent-darwin-arm64
sudo ./install_macos.sh ./synapse-agent-darwin-arm64
```

O script instala o binário em `/usr/local/bin/synapse-agent`, salva a configuração em `/Library/Application Support/SynapseAgent/config.json` (diretório de configuração com permissão `0700` e `config.json` com permissão `0600`) e registra no `launchd` o label **`SynapseAgent`**, em `/Library/LaunchDaemons/SynapseAgent.plist`.

Verificação no macOS:

```bash
sudo /usr/local/bin/synapse-agent status --config "/Library/Application Support/SynapseAgent/config.json"
sudo launchctl list | grep SynapseAgent
```

---

## 4.6 Blindagem do serviço do agente

O agente precisa de privilégio elevado para ler `/etc/shadow`, listar regras de firewall (`nft`/`iptables`), varrer arquivos SUID/SGID, executar scripts locais e atualizar o próprio binário. Para reduzir o impacto caso algum script, plugin ou falha do agente seja explorado, o serviço é instalado **blindado** em todos os caminhos de instalação (script interativo e `install-service` manual).

### Linux (systemd)

`/etc/systemd/system/SynapseAgent.service` contém, além do `ExecStart` com o caminho real do binário e do `config.json`:

| Diretiva | Efeito |
|---|---|
| `NoNewPrivileges=yes` | Processos e scripts não ganham privilégio extra (setuid/`sudo` interno falha). |
| `CapabilityBoundingSet=...` | Só capacidades necessárias: leitura privilegiada, rede (SNMP, TCP/TLS/HTTP, ping, `nft list`), processos (`ps`/`ss -p`), SMART SATA/SCSI. Sem `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_TIME`. |
| `ProtectSystem=strict` + `ReadWritePaths=/etc/synapse-agent /usr/local/bin /var/log /var/tmp /run` | O resto do sistema de arquivos fica somente leitura; o agente só escreve onde precisa (config, spool, plugins, auto-atualização). |
| `ProtectHome=read-only` | Diretórios de usuários não podem ser alterados. |
| `PrivateTmp=yes` | `/tmp` privado do serviço. |
| `ProtectKernelTunables/Modules/Logs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | Kernel, módulos, `/proc/sys`, cgroups, relógio e hostname protegidos. |
| `LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID` | Sem troca de personalidade, tempo real ou criação de arquivos SUID/SGID. |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` | Só sockets usados pelo agente. |
| `SystemCallFilter=@system-service` | Chamadas de sistema de serviço comum; as demais retornam `EPERM`. |

Verificação no host:

```bash
sudo systemd-analyze security SynapseAgent.service   # exposição ~4.8 (OK)
sudo systemctl cat SynapseAgent.service | grep -E 'ProtectSystem|CapabilityBoundingSet|NoNewPrivileges'
```

Ajustes pontuais sem editar o arquivo instalado (sobrevivem a atualizações do agente):

```bash
sudo systemctl edit SynapseAgent.service
# Exemplo — script de cliente que precisa escrever em /opt:
# [Service]
# ReadWritePaths=/opt/meu-script
# Exemplo — SMART de discos NVMe:
# [Service]
# CapabilityBoundingSet=... CAP_SYS_ADMIN
```

Efeitos conhecidos: plugins ou scripts que escrevem fora de `/etc/synapse-agent`, `/var/log`, `/tmp`, `/var/tmp` e `/run` falham (ponto de montagem somente leitura); SMART de NVMe pede `CAP_SYS_ADMIN` via drop-in; scripts com JIT (Node.js) funcionam, pois `MemoryDenyWriteExecute` não é usado; leitura de discos via SMART SATA/SCSI funciona (`CAP_SYS_RAWIO`).

### Windows (Serviço do Windows)

`install_windows.ps1` protege as pastas antes de copiar o binário:

```powershell
icacls "C:\Program Files\SynapseAgent" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administradores:(OI)(CI)F" "Usuários:(OI)(CI)RX"
icacls "C:\ProgramData\SynapseAgent"     /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administradores:(OI)(CI)F" "Usuários:(OI)(CI)RX"
```

(Nomes dos grupos traduzidos automaticamente pelo SID em cada idioma do Windows.)

Depois da instalação do serviço, o agente aplica (idempotente, também na atualização):

- **DACL restrita do serviço**: somente `SYSTEM` e `Administradores` podem iniciar, parar, reconfigurar ou consultar o serviço; usuários interativos perdem até a leitura.
- **Início automático atrasado** (`SERVICE_CONFIG_DELAYED_AUTO_START_INFO`), reduzindo a janela após o logon.
- **Recuperação por falha**: reinício em 60 s, 2 min e 5 min, com contador reiniciado a cada 24 h (equivale a `sc failure SynapseAgent reset= 86400 actions= restart/60000/restart/120000/restart/300000`).

O `config.json` continua protegido por DACL restrita aplicada pelo próprio agente (SYSTEM + Administradores).

Verificação no host (PowerShell como Administrador):

```powershell
sc.exe sdshow SynapseAgent      # deve conter apenas (A;;...;;;SY) e (A;;...;;;BA)
sc.exe qfailure SynapseAgent
```

---

## 5. Os 77 checks padrão embarcados por sistema operacional

Além da telemetria principal (CPU, RAM, discos, rede, TCP, serviços, processos e hardware) e das 5 checagens nativas em Go, cada binário já embarca via `//go:embed` apenas os scripts da sua plataforma somados aos 12 checks multiplataforma. Todos os nomes seguem o padrão `Synapse: ...` e funcionam com **auto-detecção silenciosa** (se o software não existe no host, nada é enviado) e cache de 5 minutos.

| Grupo | Quantidade | Checks incluídos |
|---|---|---|
| **Linux** (`linux-*`) | 31 | APT, Zypper, DNF/YUM, LVM, MDADM RAID, File Handles, nftables/iptables, NFS, Quotas, Bonding, DM-Multipath, Ceph, CUPS, Postfix/Mailq, Systemd failed units, IPMI, S.M.A.R.T., Dell OpenManage, ISC DHCPD, Docker Engine, Container interfaces, Logins ativos, SSHD config, IBM DB2, Oracle DB, SAP HANA, Antivírus Linux (ClamAV/Kaspersky/Symantec), Mailman, TSM Backup, Hardware RAID (StorCLI/MegaCLI) e NVIDIA GPU. |
| **BSD / macOS** (`freebsd-*`, `openbsd-*`, `darwin-*`) | 12 | ZFS Pools, HAProxy, atualizações `pkg`/`syspatch`, PF Firewall, GEOM Mirror, FreeBSD Jails, CARP HA, Inodes BSD, S.M.A.R.T., SSHD config, Logins ativos e NTP BSD. |
| **Windows** (`windows-*`) | 22 | Active Directory Replication, IIS App Pools, Hyper-V VMs, MSSQL Server, MS Exchange, Windows Update (WUA), Scheduled Tasks, Veeam Backup, Arcserve Backup, Citrix Farm, RDS Licenses, Windows DHCP Pools, Windows License, Impressoras Windows, NIC Teaming/Bonding, MPIO Multipath, Antivírus/EDR (Defender, Sophos, Bitdefender, Kaspersky, ESET, CrowdStrike, SentinelOne), Hardware RAID (StorCLI), NVIDIA GPU, MySQL, Oracle DB e MS Office License. |
| **Multiplataforma** (em todos os binários) | 12 | Apache `server-status`, Nginx `stub_status`, PostgreSQL, MySQL/MariaDB, Redis, MongoDB, DNS Resolver, JVM Jolokia, Crash Files, System Logwatch, Kernel TCP Sockets e Gateway Latency. |

---

## 6. Modo Coletor SNMP e Plugins Remotos Assinados

### 6.1 Coleta SNMP (centralizada pela web — padrão recomendado)

Cada agente instalado na rede do cliente pode coletar **SNMP v1, v2c ou v3** de switches, roteadores, firewalls, nobreaks, impressoras e servidores sem agente.

1. Marque o agente como **Coletor SNMP** na ficha da máquina ou em **Monitoramento → Agentes, Chaves e SNMP**.
2. Cadastre os equipamentos de rede como máquinas do mesmo cliente com modo **Monitorada via SNMP (via Agente Coletor)**, ou cadastre alvos SNMP avulsos na aba **Agentes, Chaves e SNMP**.
3. O servidor envia a lista de alvos, credenciais SNMP e OIDs de MIB dentro da resposta cifrada e assinada do `ingest`. No disco do cliente, todas as comunidades e senhas SNMP são salvas cifradas (`server_snmp_sealed_b64`).

> Uma máquina cadastrada como alvo **SNMP** continua sendo um host do cliente para escopo, dashboards e relatórios, mas não instala agente nem recebe token próprio. O token pertence ao agente coletor que consulta os dispositivos. Plugins locais são executados somente no agente coletor atribuído; o equipamento SNMP não executa scripts.

Opcionalmente, para redes isoladas que precisem cadastrar alvos localmente pela CLI do agente:

```bash
synapse-agent snmp mode --allow-local=true
synapse-agent snmp add --name "Switch Core" --host 192.168.10.2 --version v2c --community public
synapse-agent snmp list
```

### 6.2 Plugins locais gerenciados e entregues pelo servidor

O administrador revisa e habilita o plugin no catálogo e o atribui explicitamente a uma ou mais máquinas com agente em **Monitoramento → Agentes, Chaves e SNMP**. Essa atribuição é o opt-in administrativo por máquina. Na próxima comunicação autenticada, o servidor envia a política criptografada/assinada; o agente verifica a assinatura Ed25519 e o SHA-256, grava o script em `managed_plugins/` com permissões restritas e o executa localmente no host, sem sandbox. Desabilitar, desatribuir ou excluir o plugin faz a política deixar de anunciá-lo; no próximo contato autenticado, o agente interrompe futuras execuções e remove o arquivo local. Enquanto o agente estiver offline, a mudança fica pendente até que ele reconecte.

Não é necessário instalar `bubblewrap` nem configurar sandbox. O agente mantém opt-in, veto local, política autenticada, verificação de assinatura/hash, timeout, limite de saída e controle de processos; esses mecanismos não isolam o script dos recursos disponíveis ao usuário do serviço.

Se a política local da máquina precisar bloquear plugins atribuídos pelo servidor, o administrador local pode ativar o bloqueio de emergência. Isso apaga os arquivos gerenciados e impede a execução mesmo que o servidor continue atribuindo plugins, até o bloqueio ser removido localmente:

```bash
sudo /usr/local/bin/synapse-agent plugins mode --allow-remote=false
```

Plugins Synapse e scripts personalizados são código executável com os privilégios do serviço do agente. Use uma conta de serviço dedicada com privilégios mínimos, restrinja arquivos/segredos acessíveis, revise e homologue o código em host descartável e atribua somente aos hosts necessários. A triagem estática não garante detecção de todo código nocivo; sem sandbox, uma falha pode afetar o host.

---

### 6.3 Discos monitorados via SMART (agente 1.5.0)

1. Atualize o agente para **1.5.0** (**Solicitar atualização segura** ou **Atualizar todos os agentes**). No Linux/BSD instale `smartmontools`.
2. Abra **Monitoração › Agentes, Chaves e SNMP** › **Agentes configurados** › selecione cliente e agente. O menu **Discos monitorados via SMART (saúde, temperatura e setores)** lista os discos físicos detectados pelo agente (nome, modelo, tamanho, tipo HDD/SSD/NVMe e último estado).
3. Marque os discos que devem ser monitorados e desmarque os que não devem. Ajuste os limites de temperatura **WARN** (30–85 °C, padrão 50 °C) e **CRIT** (31–95 °C, padrão 60 °C; sempre acima do WARN, no mínimo +5 °C). Clique em **Salvar política e regras de monitoramento**.
4. No próximo ciclo (1 a 5 min) o agente passa a avaliar apenas os discos marcados. A tela mostra o último estado de cada disco.

O que é avaliado em cada disco marcado (somente leitura, sem comandos de escrita no disco):

| Situação | Estado do item `SMART [disco]` |
|---|---|
| `PASSED` sem alertas | OK |
| Autoavaliação SMART `FAILED` (health failed) | CRIT |
| Aviso crítico NVMe (`critical_warning` ≠ 0) | CRIT |
| Temperatura ≥ CRIT | CRIT |
| Desgaste (wear/remaining life) ≥ 95% | CRIT |
| Temperatura ≥ WARN, setores pendentes, não corrigíveis ou realocados > 0, desgaste ≥ 90% | WARN |
| Disco sem SMART (virtio/virtual), `smartctl` ausente ou leitura indisponível no ciclo | UNKNOWN (com o motivo) |

Os itens `SMART [disco]` entram em `monitoring_service_latest` e participam das estatísticas de serviços, dos dashboards, das regras de notificação (agrupamento e deduplicação) e da integração com chamados como qualquer outro item monitorado, inclusive na transição OK → WARN/CRIT. Discos **não marcados** não são lidos e não contam para a saúde do host. Ao desmarcar um disco, o item `SMART [disco]` deixa de ser atualizado e é removido no próximo ciclo da telemetria.

Detalhes técnicos:

- **Linux:** lê `/sys/block` (somente discos físicos: `sd*`, `nvme*`, `vd*`, `xvd*`, `hd*`, `mmcblk*`; ignora partições, `loop*`, `dm-*`, `md*`, `zram*`). Executa `smartctl --json --health --attributes --nocheck=standby /dev/<disco>` com timeout de 20 s; se a versão antiga do `smartctl` não aceitar JSON, lê a saída de texto.
- **Windows:** `Get-PhysicalDisk` para listar e `Get-StorageReliabilityCounter` (temperature, wear, read/write errors) para os discos marcados; o identificador é o `UniqueId` do disco.
- **FreeBSD/OpenBSD/macOS:** o menu funciona, mas os discos aparecem como UNKNOWN (SMART por disco ainda não implementado nessas plataformas).
- **NVMe no Linux:** o `smartctl` precisa de `CAP_SYS_ADMIN` para ler NVMe. A unidade blindada já permite SATA/SCSI (`CAP_SYS_RAWIO`); para NVMe, crie o drop-in `sudo systemctl edit SynapseAgent.service` com `CapabilityBoundingSet=... CAP_SYS_ADMIN` (mantendo as demais capacidades listadas em `systemctl cat SynapseAgent.service`).
- **Limites do servidor:** até 64 discos por host; identificadores validados (`sda`, `nvme0n1` ou `UniqueId`; caminhos como `/dev/sda` são rejeitados); resultados são sanitizados antes de gravar.
- **Testar no cliente:** `sudo smartctl -H -A /dev/sda` (Linux) ou `Get-PhysicalDisk | Get-StorageReliabilityCounter` (Windows, PowerShell como Administrador).

## 6.4 Limiares por item (WARN/CRIT) e direção do alerta

No painel do agente (**Monitoração › Agentes, Chaves e SNMP › Agentes configurados** › escolher cliente e agente › **Habilitar/desabilitar itens e thresholds**), a tabela mostra cada item monitorado com o valor atual e os limiares **Atenção (Warn)** e **Crítico (Crit)**. A partir do servidor 1.6.17:

| Situação na tabela | Efeito |
| --- | --- |
| Célula **vazia** | Item **sem limiar**: o valor não gera alerta por limiar. |
| Só **Warn** preenchido (ex.: 5) | Alerta **WARN** quando o valor for **≥ 5**. |
| **Warn 5** e **Crit 0** (Crit menor que Warn) | Limiar **mínimo**: **CRIT** quando o valor for **≤ 0** (útil para espaço livre, porcentagem de saúde etc.). |
| Limiares iguais aos do check | Nada é gravado; o check continua com seus limites padrão. |

Os limiares do próprio check aparecem pré-preenchidos; só o que o administrador alterar é gravado. Apagar uma célula que vinha do check grava "sem limite" para aquele item. Regras antigas com `0` gravadas por engano pela tabela anterior (métrica sem limiar exibida como `0`) são ignoradas no cálculo e removidas na próxima gravação.

**Falso alerta de Windows Update (corrigido).** A mensagem `Windows Update pendentes: 0 (segurança: 0) · Reboot pendente: Não · métricas fora do limite: updates_pending=0 (crítico ≤ 0), reboot_required=0 (crítico ≥ 0)` acontecia porque a tabela anterior mostrava `0` nas células vazias de métricas sem limiar (`updates_pending` só tem Warn 5; `reboot_required` não tem limiar). Ao salvar a configuração do agente, esses zeros viravam regras e o servidor, seguindo a convenção do performance data, tratava `Crit 0 < Warn 5` como "mínimo" (CRIT quando ≤ 0) e `≥ 0` como "máximo" (sempre verdadeiro). Agora:

- a tabela exibe célula vazia (não `0`) para limiares inexistentes;
- zeros gravados por engano são descartados no cálculo;
- o agente 1.6.4 marca a direção de cada métrica no performance data: `~` antes do limiar indica **mínimo** (ex.: `av_active_products=1;~0;~0|av_enabled=1;~0;~0|sig_age_days=2;7;14`), e `reboot_required` passa a levar `Warn 1`;
- servidores e agentes antigos continuam compatíveis (a direção é inferida pela convenção `crit < warn`).

### Check Synapse: Windows Antivirus (agente 1.6.4)

| Produto | Fontes de detecção |
| --- | --- |
| Microsoft Defender | `Get-MpComputerStatus`, serviço `WinDefend`, Security Center |
| Sophos | Security Center, registro ("Sophos…"), serviços `SAVService`, `SophosEndpointDefenseService`, `SophosSystemProtectionService`, `SophosFileScannerService`, `SophosHealthService`…, processos `SAVService`, `savonaccess`, `SophosFS` |
| Bitdefender | Security Center, registro, serviços `VSSERV`, `BDAuxSvc`, `BDAgent`, processos `vsserv`, `bdservicehost`, `bdagent` |
| Kaspersky | Security Center, registro, serviço `AVP`, processo `avp` |
| ESET | Security Center, registro, serviço `ESET Service`/`ekrn`, processo `ekrn` |
| CrowdStrike Falcon | Security Center, registro, serviços `CSFalconService`, `CSFalconContainer` |
| SentinelOne | Security Center, registro, serviços `SentinelAgent`, `SentinelHelperService`, `SentinelStaticEngine`… |

Métricas enviadas: `av_active_products` (quantidade de produtos ativos, mínimo, CRIT em 0), `av_enabled` (1 quando há algum produto com proteção em tempo real, mínimo, CRIT em 0) e `sig_age_days` (maior idade de assinaturas conhecida; WARN acima de 7 e CRIT acima de 14 dias). O resumo mostra os produtos **ativos** e **inativos**; o Defender desligado porque outro antivírus/EDR assumiu não é listado como falha. Máquinas sem nenhum antivírus/EDR ativo ficam **CRIT**.

## 7. Operação, revogação e solução de problemas

### Testar uma coleta única manualmente (sem esperar o serviço)

```bash
sudo /usr/local/bin/synapse-agent once --config /etc/synapse-agent/config.json
```

### Reinstalar ou trocar chaves após formatação de uma máquina

1. No Synapse Admin, abra **Monitoração › Administração › Agentes, chaves e SNMP**.
2. Localize a máquina e clique em **Revogar e refazer negociação (reinstalação)**.
3. O servidor invalida imediatamente as chaves antigas (incrementando `key_generation`), preserva todo o histórico de telemetria da máquina e gera um novo token único. As instruções aparecem logo abaixo do botão e ficam na tela até clicar em **Ocultar instruções do token**.
4. Na máquina, pare o serviço, rode o `enroll` com o novo token, instale (se preciso) e inicie o serviço.

### Forçar novo pareamento em máquina já pareada (Windows)

O binário fica em `C:\Program Files\SynapseAgent\synapse-agent.exe` e a configuração em
`C:\ProgramData\SynapseAgent\config.json`. O serviço do Windows chama-se **`SynapseAgent`**.

Abra **PowerShell como Administrador** e execute (troque `TOKEN`, `https://SERVIDOR:8766` e o intervalo):

```powershell
$exe = "$env:ProgramFiles\SynapseAgent\synapse-agent.exe"
$cfg = "$env:ProgramData\SynapseAgent\config.json"

# 1) Pare o serviço: sem isso ele continua usando a configuração antiga em memória.
& $exe stop-service --config $cfg

# 2) (Opcional) Guarde a configuração antiga antes de substituí-la.
Copy-Item $cfg "$cfg.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"

# 3) Pareamento com o token gerado em "Revogar e refazer negociação".
& $exe enroll --server "https://SERVIDOR:8766" --token "TOKEN" --interval 60 --config $cfg
# Se o servidor usa CA privada ou certificado autoassinado, acrescente:
#   --ca-cert "C:\ProgramData\SynapseAgent\server.crt"

# 4) Reinstale (mantém o serviço já existente) e inicie.
& $exe install-service --config $cfg
& $exe start-service   --config $cfg

# 5) Confira: a "Geração de chave" e o "Fingerprint" devem ser novos.
& $exe status --config $cfg
Get-Service SynapseAgent
```

Observações importantes no Windows:

- **`install_windows.ps1` não faz novo pareamento** em máquina que já tem `config.json`: ele apenas atualiza o binário e preserva a identidade. Para forçar um novo pareamento é preciso rodar o `enroll` (passo 3) com o token novo.
- O `enroll` substitui o `config.json` por inteiro, mas **preserva os alvos SNMP locais** (`LocalSNMPTargets`), a opção de SNMP local, o diretório de plugins e a autorização de plugins remotos.
- Se o `stop-service` acusar serviço inexistente, pode ignorar: é um primeiro pareamento.
- Se a máquina estiver atrás de proxy reverso ou com CA privada, o caminho do certificado (`--ca-cert`) precisa ser informado de novo, porque o novo `config.json` não herda o anterior.
- Permissões: rode o PowerShell como Administrador. As pastas são restritas a SYSTEM/Administradores (`icacls`).

**Limpeza total (opcional)** — quando o `config.json` estiver corrompido ou quiser começar do zero:

```powershell
$exe = "$env:ProgramFiles\SynapseAgent\synapse-agent.exe"
$cfg = "$env:ProgramData\SynapseAgent\config.json"
& $exe stop-service --config $cfg
& $exe uninstall-service --config $cfg
Remove-Item $cfg -Force -ErrorAction SilentlyContinue
# Gere um novo token no Synapse Admin e rode novamente:
#   install_windows.ps1 -Token "TOKEN" -ServerUrl "https://SERVIDOR:8766" [-CaCert "C:\ProgramData\SynapseAgent\server.crt"]
```

### Forçar novo pareamento em máquina já pareada (Linux/macOS/FreeBSD)

```bash
sudo synapse-agent stop-service
sudo synapse-agent enroll --server https://SERVIDOR:8766 --token TOKEN --interval 60   # + --ca-cert se usar CA privada
sudo synapse-agent install-service
sudo synapse-agent start-service
sudo synapse-agent status
```

No macOS o binário fica em `/usr/local/bin/synapse-agent` e a configuração em
`/Library/Application Support/SynapseAgent/config.json` (use `--config` para apontá-la explicitamente).

### Problemas comuns

| Sintoma | Causa provável | Como resolver |
|---|---|---|
| `connection refused` na porta `8766` | `SYNAPSE_AGENT_API_BIND` está em `127.0.0.1` ou porta bloqueada no firewall | Defina `SYNAPSE_AGENT_API_BIND=0.0.0.0` no `.env` do servidor, reinicie `./run_https.sh` e libere `8766/tcp`. |
| `x509: certificate signed by unknown authority` | Servidor usa certificado autoassinado ou CA interna | Passe `--ca-cert /caminho/server.crt` no `enroll`. A opção `--insecure` foi removida. |
| `timestamp_out_of_window` / `401` | Relógio do cliente ou servidor dessincronizado (>5 min) | Ajuste NTP/Chrony/W32Time no cliente e no servidor. Desde a 1.2.4 o agente informa a diferença em segundos no `status` e se recupera sozinho. |
| `replay_detected` / `401` | O servidor já aceitou uma sequência maior (restauração de backup do banco ou do `config.json`) | Desde a 1.2.4 o agente ressincroniza o contador sozinho no próximo ciclo. |
| Checks Python não aparecem | `python3` não está instalado no host | Comportamento esperado; instale `python3` se desejar os 12 checks multiplataforma. |
| Pareou, mas o painel só mostra o contato do `enroll` | Serviço não está rodando (o `enroll` não inicia o serviço) ou falha em cada ciclo | Windows: `Get-Service SynapseAgent` e `synapse-agent.exe status --config C:\ProgramData\SynapseAgent\config.json` (mostra "Último erro de envio" e as últimas linhas de `agent.log`). Linux: `systemctl status SynapseAgent` e `journalctl -u SynapseAgent -n 30`. Teste um envio manual: `synapse-agent once`. |
| Agente aparece `OFFLINE` após revogação | Chave antiga foi revogada pelo administrador | Gere novo token em **Agentes, Chaves e SNMP** e rode novo `enroll` no cliente. |
| `erro no servidor de telemetria (HTTP 500): internal_error (ref=…)` | O servidor recusou gravar algum dado deste host (dado inválido enviado pelo agente ou estrutura de banco desatualizada) | Localize `agent_ingest_errors.log` em `/var/log/synapse-admin` ou no diretório definido por `SYNAPSE_LOG_DIR`; os fallbacks são o diretório do projeto e o diretório temporário do servidor. A falha é registrada com a `ref` exibida pelo agente, a tabela/coluna e o erro do PostgreSQL. SCA, VULN, inventário de hardware, logs de segurança e SNMP já não derrubam a telemetria principal. Peça o trecho do log com aquela `ref` ao suporte. |
| `Windows Update pendentes: 0 … métricas fora do limite: updates_pending=0 (crítico ≤ 0)` (falso CRIT) | Regras com `0` gravadas pela tabela antiga de itens | Corrigido no servidor 1.6.17 e no agente 1.6.4. Atualize servidor e agente; a regra errada é ignorada e some ao salvar a configuração do agente novamente (seção **6.4 Limiares por item**). |
| `Synapse: Security Logs`: `Logs de segurança indisponíveis: falha de leitura ou permissão` | Até o agente 1.6.4, qualquer erro do `Get-WinEvent` (inclusive "No events were found", quando simplesmente não houve logon falho, bloqueio ou alerta do Defender na última hora) virava UNKNOWN | Atualize o agente para **1.6.5**: sem eventos o item fica **OK** (0 falhas). Se a mensagem passar a terminar em `— sem permissão para ler o Event Log Security`, o agente não está rodando como serviço (SYSTEM): use `synapse-agent.exe install-service`/`start-service` em terminal elevado em vez de rodar `once` como usuário comum. `Defender: log ausente` apenas indica que o canal do Defender não existe (comum com outro antivírus). |
| `Synapse: Windows Antivirus`: nenhum produto ativo / CRIT em máquina com antivírus | Antivírus desligado, serviço parado, assinaturas > 14 dias ou produto não reconhecido | O resumo do item lista os produtos encontrados (ativos e inativos). Inicie o serviço, atualize as assinaturas ou abra o console do produto. Produtos não suportados: `synapse-agent checks results` no cliente mostra o resultado detalhado. |

#### Diagnóstico de `HTTP 500 internal_error`

1. No cliente, rode `synapse-agent once` (Windows: `& $exe once --config $cfg`). A mensagem mostra `internal_error (ref=xxxxxxxx)` a partir do agente 1.6.3.
2. No servidor, procure a referência: `grep <ref> /var/log/synapse-admin/agent_ingest_errors.log` (ou `journalctl -u synapse | grep agent_ingest_failed`).
3. A linha JSON traz `sqlstate`, `table_name`, `column_name` e `error`; abaixo vem o traceback completo. As causas mais comuns são:
   - `22003 integer out of range`: contador maior que o tipo da coluna (corrigido automaticamente para BIGINT na 1.6.16);
   - `42703 column ... does not exist`: banco criado por versão antiga sem alguma coluna (corrigido automaticamente na 1.6.16);
   - `22021 ... NUL (0x00) bytes`: texto com caracteres de controle vindo do sistema (agora removidos pelo servidor).
4. Se a falha persistir depois da 1.6.16, envie ao suporte o bloco do log (JSON + traceback) correspondente à `ref`.

#### Novidades do agente 1.6.5

- Check **Synapse: Security Logs** no Windows: contagem tolerante a "nenhum evento no período" (4625/4771, 4740, 1102 e Defender 1116/1117), log do Defender ausente informado no resumo e motivo real quando não houver permissão; timeout de 15 s.

#### Novidades do agente 1.6.4

- Check **Synapse: Windows Antivirus** cobre Defender, Sophos, Bitdefender, Kaspersky, ESET, CrowdStrike e SentinelOne (Security Center, registro, serviços e processos).
- Direção de limiares no performance data (`~` = mínimo); métricas `av_active_products`, `av_enabled` e `sig_age_days`; `reboot_required` com `Warn 1` no check **Synapse: OS Updates & Reboot**.
- Timeout dos checks embarcados de 4 s para 8 s (consultas de antivírus no PowerShell 5.1).

#### Novidades do agente 1.6.3

- Mensagem de erro do servidor mostra a referência curta (`ref`) gravada em `/var/log/synapse-admin/agent_ingest_errors.log`, com fallback configurável. Não confunda os logs do agente com os do servidor.
- Coletas no Windows via PowerShell forçam saída UTF-8 (`[Console]::OutputEncoding`), evitando nomes de serviços, discos e fabricantes com acentos corrompidos.

### Listar no cliente os itens monitorados pelo agente

```bash
sudo /usr/local/bin/synapse-agent checks results --config /etc/synapse-agent/config.json
sudo /usr/local/bin/synapse-agent checks results --config /etc/synapse-agent/config.json --json
```

A tabela mostra tipo (Sistema, Disco, Interface, Processo, Serviço, Plugin, SNMP, REST), nome do item, origem, estado, duração e valor/resultado da última coleta. O `--json` devolve o relatório completo, incluindo limites warn/crit e métricas.

O comando `status` mostra ainda **Último envio aceito** e **Último erro de envio**. O rótulo `Estado: ATIVO` indica apenas que o `config.json` está pareado e não revogado; a confirmação de comunicação vem desses dois campos ou do painel do servidor. Diagnóstico detalhado: [Agente offline no painel](AGENTE_OFFLINE_E_DIAGNOSTICO.md).


Referência completa de todos os subcomandos e flags do agente: [Manual de uso — Comandos do agente na linha de comando](MANUAL_DE_USO.md#comandos-do-agente-na-linha-de-comando).
