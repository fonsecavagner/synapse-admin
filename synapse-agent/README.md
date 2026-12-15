# Synapse Admin Monitoring Agent (Go)

Agente próprio multiplataforma escrito em Go (**Linux**, **FreeBSD**, **OpenBSD**, **Windows** e **macOS**) para envio de telemetria em modo **push** criptografado ao servidor Synapse Admin (`agent_api.py`).

## Recursos principais

- **Serviço nativo:** `systemd` (Linux), Windows Service Manager (Windows) e `launchd` (macOS).
- **Criptografia individual por agente e autenticação mútua:** na primeira conexão (`enroll`), negocia pares assimétricos exclusivos **X25519** + **Ed25519**, deriva chave de sessão **AES-256-GCM** via **HKDF-SHA256**, assina cada envio com proteção anti-replay (`last_seq`) e **verifica obrigatoriamente a assinatura Ed25519 (`server_signature`) do servidor** na resposta cifrada antes de aplicar políticas ou alvos SNMP.
- **Detecção automática dos principais serviços Linux e Windows:** catálogo curado (`known_services.go`) que identifica automaticamente serviços essenciais de banco de dados, web/proxy, containers, AD/DNS/DHCP, RDP/SSH, virtualização, backup, antivírus, impressão e mensageria (inclusive instâncias nomeadas como `MSSQL$...` e `postgresql@...`), relatando categoria e status mesmo quando parados.
- **Credenciais SNMP cifradas em repouso:** comunidades SNMP v1/v2c e senhas SNMP v3 são seladas em disco (`config.json` permissão `0600`) com AES-256-GCM derivado via HKDF (`server_snmp_sealed_b64` / `local_snmp_sealed_b64`), nunca ficando em texto claro no arquivo.
- **Revogação e reinstalação:** se o administrador revogar ou reemitir as chaves no Synapse Admin, o agente interrompe envios antigos e permite novo `enroll` preservando alvos SNMP locais.
- **Intervalo configurável na instalação:** `30` (30s), `60` (1 minuto, padrão), `120` (2 minutos), `180` (3 minutos) ou `300` (5 minutos).
- **Jitter entre envios:** depois de cada ciclo, o serviço adiciona aleatoriamente de 0 a 10.000 ms ao intervalo-base; o primeiro ciclo continua imediato e `once` não recebe atraso.
- **Coletas nativas Synapse e 77 checks padrão embarcados por plataforma (`//go:embed`):** além da telemetria básica (CPU, load, RAM/swap, discos, rede RX/TX, conexões TCP, serviços nativos, top processos e inventário de hardware) e das checagens nativas em Go (`synapse_checks.go`), cada binário embarca automaticamente os scripts padrão da sua plataforma (`.sh`, `.bash`, `.py`, `.ps1`, `.vbs`, `.bat`) com auto-detecção silenciosa e cache de 5 minutos:
  - **Linux (`builtin_checks/linux/` — 31 checks):** APT, Zypper, DNF/YUM, LVM, MDADM RAID, File Handles, nftables/iptables, NFS, Quotas, Bonding, DM-Multipath, Ceph, CUPS, Postfix/Mailq, Systemd failed units, IPMI, S.M.A.R.T., Dell OpenManage, ISC DHCPD, Docker Engine, Container interfaces, Logins, SSHD config, IBM DB2, Oracle DB, SAP HANA, Antivírus Linux, Mailman, TSM, Hardware RAID (StorCLI/MegaCLI) e NVIDIA GPU.
  - **BSD / macOS (`builtin_checks/bsd/` — 12 checks):** ZFS Pools, HAProxy, BSD pkg/syspatch updates, PF Firewall, GEOM Mirror, FreeBSD Jails, CARP HA, Inodes BSD, S.M.A.R.T., SSHD config, Active Logins e NTP.
  - **Windows (`builtin_checks/windows/` — 22 checks):** AD Replication, IIS App Pools, Hyper-V VMs, MSSQL (`.vbs`), MS Exchange, Windows Update WUA (`.vbs`), Scheduled Tasks, Veeam Backup, Arcserve Backup, Citrix Farm, RDS Licenses (`.vbs`), Windows DHCP Pools, Windows License, Windows Printers, NIC Teaming/Bonding, MPIO Multipath (`.vbs`), Antivírus Defender, Hardware RAID (`.bat`), NVIDIA GPU, MySQL, Oracle DB e MS Office License.
  - **Multiplataforma (`builtin_checks/common/` — 12 checks Python):** Apache `server-status`, Nginx `stub_status`, PostgreSQL, MySQL/MariaDB, Redis, MongoDB, DNS Resolver, JVM Jolokia, Crash Files, System Logwatch, Kernel TCP Sockets e Gateway Latency.

## Compilação (cross-compile)

Requer Go 1.24+:

```bash
cd synapse-agent
make test
make build-all
```

Os binários estáticos são gerados em `dist/`:

- `synapse-agent-linux-amd64`
- `synapse-agent-linux-arm64`
- `synapse-agent-freebsd-amd64`
- `synapse-agent-freebsd-arm64`
- `synapse-agent-openbsd-amd64`
- `synapse-agent-windows-amd64.exe`
- `synapse-agent-darwin-amd64`
- `synapse-agent-darwin-arm64`

## Instalação rápida

1. No Synapse Admin, abra **Monitoramento → Agentes, Chaves e SNMP**, habilite a máquina e copie o **token único de pareamento**.
2. Execute o instalador do sistema alvo:
   - **Linux:** `sudo ./scripts/install_linux.sh ./dist/synapse-agent-linux-amd64`
   - **Windows (PowerShell Administrador):** `.\scripts\install_windows.ps1 -BinaryPath .\dist\synapse-agent-windows-amd64.exe`
   - **macOS:** `sudo ./scripts/install_macos.sh ./dist/synapse-agent-darwin-arm64`

## Configuração de SNMP (centralizada pela web vs. local opcional)

**Recomendação de segurança:** gerencie todos os alvos SNMP, vinculações de máquinas SNMP ao agente coletor e perfis de MIB diretamente pela **interface web do Synapse Admin**. Por padrão, o agente opera com `allow_local_snmp: false` (modo gerenciado pelo servidor), ignorando alvos locais na coleta e evitando deriva de configuração.

Caso um ambiente isolado precise cadastrar alvos SNMP localmente pela CLI, habilite explicitamente com `synapse-agent snmp mode --allow-local=true` (ou desative com `--allow-local=false`):

```bash
# Habilitar/desabilitar alvos SNMP locais (padrão: false)
synapse-agent snmp mode --allow-local=true

# SNMP v2c
synapse-agent snmp add --name "Switch Core" --host 192.168.10.2 --version v2c --community public

# SNMP v3 (authPriv)
synapse-agent snmp add --name "Firewall" --host 192.168.10.1 --version v3 \
  --v3-user synapse_ro --v3-level authPriv \
  --v3-auth-proto SHA256 --v3-auth-pass "SenhaAuth" \
  --v3-priv-proto AES --v3-priv-pass "SenhaPriv"

# Listar / remover
synapse-agent snmp list
synapse-agent snmp remove --name "Switch Core"
```

## Plugins Synapse e pacotes externos `.mkp` (`exchange.checkmk.com`) — opt-in seguro

Os administradores podem usar modelos prontos do Synapse, cadastrar scripts próprios ou importar pacotes `.mkp` externos do `exchange.checkmk.com` (**função experimental**, que pode não funcionar com todos os plugins de terceiros) diretamente pela interface web do Synapse Admin. Os scripts são distribuídos exclusivamente dentro da resposta criptografada (AES-256-GCM) e **assinada com Ed25519 pelo servidor**, com verificação obrigatória de **SHA-256** antes da gravação em `managed_plugins/` (`0700`) e da execução.

Por segurança, a execução de plugins remotos vem **desabilitada por padrão** (`allow_remote_plugins: false`). Para autorizar um host a executar plugins enviados pelo servidor:

Na interface web, scripts importados de MKP e scripts personalizados passam por pré-teste estático de sintaxe, sem executar código de terceiros no servidor. Scripts externos entram inativos no catálogo; habilitação e atribuição exigem revisão explícita. O pré-teste não comprova segurança ou funcionamento no host: PowerShell, cmd e VBScript precisam de validação no SO de destino. A execução remota continua exigindo opt-in local no agente.

```bash
# Habilitar ou desabilitar plugins remotos assinados
sudo synapse-agent plugins mode --allow-remote=true
sudo synapse-agent plugins mode --allow-remote=false

# Listar plugins sincronizados e hashes SHA-256
synapse-agent plugins list
```

## Atualização de instalação existente

Execute o instalador da nova versão com o binário atualizado. Se houver `config.json` e binário instalado, o instalador valida a configuração, interrompe o serviço, substitui somente o executável e reinicia o serviço sem solicitar token nem chamar `enroll`. UUID, chaves, sessão, sequência, alvos SNMP e demais políticas locais permanecem no arquivo. Se a configuração existir mas o binário estiver ausente ou a configuração for inválida, o instalador aborta para evitar sobrescrever a identidade. O binário anterior é mantido para rollback durante a operação de atualização.
