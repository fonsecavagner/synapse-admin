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
  - **Checks locais adicionais de containers/VMs:** Podman por `podman ps --all --format json`, libvirt/KVM por `virsh --readonly` com URI explícita e LXC por `lxc-ls --defined`; execução sem shell, allowlist fechada de argumentos, timeout de 2 s, saída limitada a 256 KiB e cache de 5 min. Docker e Hyper-V já possuem checks próprios. Proxmox e Kubernetes têm detecção de serviços no catálogo nativo. Nutanix Prism, APIs de cluster Kubernetes/Proxmox e QEMU QMP direto não são consultados automaticamente: exigem configuração explícita de identidade/credenciais, versões e ACLs, ou socket QMP restrito. Veja [`docs/AGENTE_CHECKS_PLATAFORMAS.md`](../docs/AGENTE_CHECKS_PLATAFORMAS.md) para a cobertura, limites e requisitos por plataforma.

## Compilação (cross-compile)


Requer Go 1.27.3 ou superior, conforme a diretiva do módulo em `go.mod`:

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

## Consultar localmente os resultados dos checks

O agente salva o snapshot completo mais recente ao lado do arquivo de configuração: métricas do sistema, discos, interfaces, processos e serviços; resultados SNMP; checks de API REST; e plugins embarcados Synapse, locais e remotos, incluindo resumo, estado e métricas. O relatório é substituído a cada coleta, cifrado com AES-256-GCM usando a chave individual do agente e protegido por permissões restritas (`0600` em Unix; ACL protegida no Windows). As credenciais de configuração não fazem parte do snapshot.

```bash
# Exibição legível no terminal
sudo synapse-agent checks results --config /etc/synapse-agent/config.json

# Para automação ou integração com ferramentas locais
sudo synapse-agent checks results --config /etc/synapse-agent/config.json --json

# Forçar uma coleta imediata antes de consultar (também tenta enviar ao servidor)
sudo synapse-agent once --config /etc/synapse-agent/config.json
```

O caminho do relatório cifrado é `<caminho-do-config>.check-results.json`, por exemplo `/etc/synapse-agent/config.json.check-results.json`; não abra ou altere o arquivo diretamente. O comando o autentica e decifra localmente. Se ainda não houver uma coleta, informa isso. O relatório contém somente o último ciclo e não substitui o histórico armazenado pelo servidor. A opção `--json` inclui o snapshot completo e pode conter inventário e nomes de processos; proteja a saída ao redirecioná-la para arquivo.

## Transporte seguro e certificados

O pareamento e toda comunicação do agente exigem HTTPS com validação normal do certificado; URLs `http://` são recusadas antes de qualquer envio do token. Para certificados emitidos por uma CA privada ou autoassinados, forneça o caminho PEM dessa CA com `synapse-agent enroll --ca-cert /caminho/ca.pem` (o instalador Linux também solicita esse caminho). Não use `--insecure`: essa opção não existe. Configurações com `insecure_skip_verify` precisam removê-lo e configurar uma CA confiável antes de executar o agente.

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

## Plugins Synapse e scripts aprovados — opt-in seguro

Os administradores podem usar modelos prontos Synapse ou cadastrar scripts próprios, revisados e aprovados explicitamente, pela interface web do Synapse Admin. Os scripts são distribuídos exclusivamente dentro da resposta criptografada (AES-256-GCM) e **assinada com Ed25519 pelo servidor**, com verificação obrigatória de **SHA-256**. O agente executa os scripts diretamente no host, sem exigir sandbox.

O opt-in por host é feito pelo administrador no Synapse Admin: habilitar o plugin no catálogo e atribuí-lo explicitamente à máquina com agente. A política criptografada e assinada é sincronizada com o agente; `allow_remote_plugins` representa a política recebida, não exige uma segunda autorização local. Um bloqueio local persistente pode, entretanto, vetar a execução mesmo com atribuição no servidor.

Na interface web, scripts personalizados passam por pré-teste estático de sintaxe e triagem de indicadores conhecidos, sem executar o código no servidor. A habilitação e atribuição exigem revisão e confirmação explícitas do administrador. O pré-teste não comprova segurança ou funcionamento no host e pode ter falsos positivos ou deixar passar conteúdo nocivo. A execução usa a identidade e os privilégios do serviço do agente, com timeout, limite de saída, controle de processos e validação de integridade; esses controles não isolam o script nem limitam os arquivos, processos e credenciais que a conta de serviço pode alcançar.

**Risco operacional:** scripts podem alterar o host, acessar dados e credenciais disponíveis ao usuário do agente, ou afetar serviços. Execute o agente sob uma conta de serviço dedicada com privilégios mínimos, limite permissões de arquivos e segredos, revise o código e teste em host descartável antes de habilitar e atribuir plugins. Não instale `bubblewrap` como requisito para essa funcionalidade; não há isolamento de sandbox.

```bash
# Remover o veto local; isso não cria atribuições no servidor
sudo synapse-agent plugins mode --allow-remote=true
# Bloqueio local de emergência (apaga arquivos gerenciados; prevalece sobre o servidor)
sudo synapse-agent plugins mode --allow-remote=false

# Listar plugins sincronizados e hashes SHA-256
synapse-agent plugins list
```

## Atualização de instalação existente

Execute o instalador da nova versão com o binário atualizado. Se houver `config.json` e binário instalado, o instalador valida a configuração, interrompe o serviço, substitui somente o executável e reinicia o serviço sem solicitar token nem chamar `enroll`. UUID, chaves, sessão, sequência, alvos SNMP e demais políticas locais permanecem no arquivo. Se a configuração existir mas o binário estiver ausente ou a configuração for inválida, o instalador aborta para evitar sobrescrever a identidade. O binário anterior é mantido para rollback durante a operação de atualização.
