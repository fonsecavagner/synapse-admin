> **Backend de banco de dados:** somente PostgreSQL é suportado. Configure uma instância/schema PostgreSQL isolado para testes; não use o banco de produção.

> **Essencial: PostgreSQL com a extensão TimescaleDB desde o início.** Toda instalação nova cria a extensão antes do primeiro acesso (passo 4 abaixo e §13.1 de [DOCUMENTACAO_COMPLETA.md](DOCUMENTACAO_COMPLETA.md)). Assim o histórico de telemetria nasce em hypertables comprimidos e a retenção descarta chunks vencidos com `drop_chunks`, sem `DELETE`. Sem ela o Synapse funciona, mas sem compressão, com mais disco e mais custo de limpeza. Ligar a extensão depois também funciona: na inicialização seguinte o app converte o histórico existente em lotes (advisory lock, até o limite de `SYNAPSE_TIMESCALEDB_MAX_ROWS`), e um backup de qualquer época restaura normalmente.

# Instalação do Servidor e Configurações Iniciais

Este guia descreve como instalar, proteger e realizar a configuração inicial do servidor **Synapse Admin** em ambiente Linux (recomendado para produção) ou Windows (uso local ou atrás de proxy reverso HTTPS).

---

## 1. Requisitos do servidor

- **Sistema operacional:** Linux 64 bits (`amd64` ou `arm64`, ex.: Debian 12+, Ubuntu 22.04+, Rocky/AlmaLinux 9+) recomendado para produção com `./run_https.sh`. Windows 10/11 ou Server é suportado para execução local ou atrás de proxy reverso TLS.
- **Python:** `3.12` ou superior com módulo `venv` e `pip` (a aplicação usa `datetime.UTC`, disponível a partir do 3.11; o `requirements.lock` é gerado com 3.12).
- **PostgreSQL:** servidor local com schemas `app` e `telemetry`; os utilitários cliente `pg_dump` e `pg_restore` são necessários para backups/restaurações. **TimescaleDB (essencial desde a instalação):** extensão criada uma vez pelo administrador do PostgreSQL (requer superusuário); o usuário do app não precisa desse privilégio depois.
- **OpenSSL CLI:** obrigatório no Linux/macOS para validação automática do par de certificado/chave TLS pelo `./run_https.sh`.
- **Recursos recomendados (testados com agentes reais):**
  - até 50 agentes ou hosts: 2 vCPUs, 2–4 GB de RAM e 20 GB de disco SSD;
  - 50–200: 2–4 vCPUs, 4–8 GB e 40 GB;
  - 200–400: 4 vCPUs, 8–12 GB e 60–80 GB;
  - 400–800: 4–8 vCPUs, 12–16 GB e 100–150 GB;
  - 800–2 000 ou mais: 8–16 vCPUs, 16–32 GB e 200 GB ou mais, com PostgreSQL dedicado.

  Com 800 agentes, a telemetria ocupa cerca de 1,15 GB por dia. Detalhes, premissas e regras de dimensionamento estão em [SEGURANCA_SERVIDOR_ANTIATAQUES.md](SEGURANCA_SERVIDOR_ANTIATAQUES.md).
- **Proteção do servidor:** após a instalação, execute `sudo bash scripts/install_protection.sh` (firewall ufw ou iptables, fail2ban, sysctl, systemd e, opcionalmente, nginx e AppArmor) e depois `sudo .venv/bin/python scripts/server_security_audit.py`. Veja [SEGURANCA_SERVIDOR_ANTIATAQUES.md](SEGURANCA_SERVIDOR_ANTIATAQUES.md).
- **Go `1.24+` (opcional):** necessário apenas se você quiser recompilar os binários do `synapse-agent` a partir do código-fonte; os 8 binários pré-compilados já acompanham a pasta `synapse-agent/dist/`.

---

## 2. Portas de rede utilizadas pelo servidor

| Serviço | Variável no `.env` | Porta padrão | Bind padrão | Quem precisa acessar |
|---|---|---|---|---|
| **Interface Web (Streamlit)** | `PORT` | `8501` | `0.0.0.0` (com TLS) / `127.0.0.1` (sem TLS) | Navegadores dos administradores, operadores, visualizadores e (se `PUBLIC_APP_URL` configurado) clientes abrindo links de aceite de proposta. |
| **Gateway de cookie HttpOnly** | `SESSION_COOKIE_GATEWAY_PORT` | `8767` | `0.0.0.0` com TLS / `127.0.0.1` sem TLS | Navegador; deve usar o mesmo hostname público da interface. |
| **API de Agentes Go** | `SYNAPSE_AGENT_API_PORT` | `8766` | `127.0.0.1` (altere para `0.0.0.0` para receber agentes da rede) | Máquinas clientes com `synapse-agent` (tráfego de saída dos clientes para o servidor). |

> **Atenção:** no `run_https.sh`, se `SYNAPSE_AGENT_API_BIND` não for definido no `.env`, a API de agentes escuta apenas em `127.0.0.1`. Para receber conexões de agentes em outras máquinas ou via VPN, descomente e defina `SYNAPSE_AGENT_API_BIND=0.0.0.0` no `.env`.

---

## 3. Instalação passo a passo no Linux

### 3.1 Preparar diretórios e ambiente virtual

```bash
sudo apt install python3-venv python3-pip postgresql postgresql-client unzip
getent passwd synapse >/dev/null || sudo useradd --system --home /opt/Synapse --shell /usr/sbin/nologin synapse
sudo -u postgres createuser --login synapse
sudo -u postgres createdb --owner=synapse synapse_admin

# ESSENCIAL: PostgreSQL com TimescaleDB desde o início (histórico comprimido e retenção por drop_chunks).
# Faça antes da primeira inicialização do app. O usuário do app NÃO pode criar a extensão: use superusuário.
# 1) Repositório oficial (packagecloud) do codename real; Debian: troque "ubuntu" por "debian".
sudo apt install -y gnupg postgresql-common apt-transport-https lsb-release wget
DISTRO_CODENAME="$(lsb_release -c -s)"
echo "deb https://packagecloud.io/timescale/timescaledb/ubuntu/ ${DISTRO_CODENAME} main" \
  | sudo tee /etc/apt/sources.list.d/timescaledb.list
wget --quiet -O - https://packagecloud.io/timescale/timescaledb/gpgkey \
  | sudo gpg --dearmor -o /etc/apt/trusted.gpg.d/timescaledb.gpg
sudo apt update
# 2) Pacote da mesma versão principal do PostgreSQL (+ clientes pg_dump/pg_restore).
PG_MAJOR="$(sudo -u postgres psql -Atqc 'SHOW server_version' | cut -d. -f1)"
sudo apt install "timescaledb-2-postgresql-${PG_MAJOR}" "postgresql-client-${PG_MAJOR}"
# 3) Acrescente timescaledb ao shared_preload_libraries PRESERVANDO as demais bibliotecas
#    (ex.: pg_stat_statements,timescaledb) e reinicie:
sudo systemctl restart postgresql
# 4) Depois do reinício, crie a extensão com superusuário e confirme a versão.
sudo -u postgres psql -d synapse_admin -c 'CREATE EXTENSION IF NOT EXISTS timescaledb;'
sudo -u postgres psql -d synapse_admin -c "SELECT extversion FROM pg_extension WHERE extname='timescaledb';"
# 5) Depois de iniciar o Synapse: .venv/bin/python telemetry_timescale.py --status  (mode: ready)

# Exemplo no caminho esperado pelas unidades systemd incluídas
sudo mkdir -p /opt/Synapse
sudo chown -R "$USER":"$USER" /opt/Synapse
cd /opt/Synapse

# Extraia o ZIP distributivo ou clone o repositório Git nesta pasta
# unzip synapse_admin_full_distribution.zip -d /opt/Synapse

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3.2 Criar o arquivo `.env` e gerar a chave de criptografia

Copie o modelo `.env.example` e restrinja imediatamente as permissões do arquivo:

```bash
cp .env.example .env
chmod 600 .env
```

Gere a chave Fernet (`APP_ENCRYPTION_KEY`) uma única vez:

```bash
.venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```


### 3.3 Variáveis principais do `.env`

Edite `.env` e ajuste as variáveis conforme o ambiente:

```ini
# Obrigatórias na primeira inicialização
APP_ENCRYPTION_KEY=COLE_A_CHAVE_FERNET_GERADA_AQUI
BOOTSTRAP_ADMIN_USERNAME=admin
BOOTSTRAP_ADMIN_NAME=Administrador
ADMIN_PASSWORD=UseUmaSenhaForteComPeloMenos12Caracteres!

# PostgreSQL local: o backend padrão usa socket Unix e os schemas app/telemetry
SYNAPSE_DATABASE_BACKEND=postgresql
DATABASE_URL="host=/var/run/postgresql dbname=synapse_admin"

# Opcional: URL HTTPS pública usada nos links de aceite de propostas (sem barra final ou parâmetros)
# PUBLIC_APP_URL=https://synapse.suaempresa.com.br

# Opcional: marque true somente se o TLS terminar em proxy reverso (Nginx/Caddy/Traefik)
# SESSION_COOKIE_SECURE=true

# Cookie de autenticação HttpOnly. Configure a origem EXATA exibida no navegador.
# Com proxy HTTPS na porta 443, use https://synapse.suaempresa.com.br.
# Acesso direto pelo launcher na porta 8501 exige https://synapse.suaempresa.com.br:8501.
SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN=https://synapse.suaempresa.com.br:8501
SESSION_COOKIE_GATEWAY_URL=https://synapse.suaempresa.com.br:8767
SESSION_COOKIE_GATEWAY_PORT=8767
# Opcional: hosts adicionais aceitos pelo painel (sem https:// e sem porta).
# O host de SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN é sempre aceito.
# SYNAPSE_ALLOWED_HOSTS=controle.empresa.local,10.0.0.20
# Se houver proxy reverso, encaminhe também a porta 8767 ao mesmo servidor
# e preserve TLS até o gateway, ou termine TLS no gateway com o certificado configurado.

# Opcional: chave de compatibilidade para backups automáticos legados sem senha configurada na interface
# SYNAPSE_AUTO_BACKUP_KEY=GereOutraChaveForteSeparadaAqui

# API de Agentes Go (obrigatório ajustar BIND=0.0.0.0 para agentes remotos/VPN)
SYNAPSE_AGENT_API_ENABLED=1
SYNAPSE_AGENT_API_BIND=0.0.0.0
SYNAPSE_AGENT_API_PORT=8766
SYNAPSE_AGENT_API_TLS=1
# Retenção configurável dos históricos de telemetria: 30, 60, 120, 365 ou 730 dias.
SYNAPSE_TELEMETRY_RETENTION_DAYS=30
SYNAPSE_SECURITY_EVENT_RETENTION_DAYS=90

```

Observações sobre o provisionamento inicial:
- `ADMIN_PASSWORD` precisa ter **no mínimo 12 caracteres** e só é lida quando o banco ainda não possui nenhum usuário cadastrado. Depois de criar o primeiro administrador, você pode remover `ADMIN_PASSWORD` do `.env`.

#### 3.3.1 Instalação protegida: o mínimo para mexer no `.env`

No modo proxy (opção 2 do menu do `install_protection.sh`), o instalador preenche o resto do `.env` por você (binds em `127.0.0.1`, `PUBLIC_APP_URL`, `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN`/`_URL`, `SYNAPSE_BEHIND_TRUSTED_PROXY`, API de agentes na 443 com `SYNAPSE_AGENT_TRUSTED_PROXIES`), gera o certificado (autoassinado de 365 dias no primeiro uso ou Let's Encrypt) e libera o firewall. Antes de rodar o instalador, edite **somente** estas variáveis:

| Variável | Valor | Por quê |
|---|---|---|
| `PUBLIC_APP_URL` | `https://painel.suaempresa.com.br` | Endereço **exato** que o operador vai digitar no navegador. Define o `server_name` do nginx, o `Origin` aceito pelo gateway de cookie e o `allowedHosts` do Streamlit. Sem barra final e sem porta quando o acesso é pela 443. |
| `APP_ENCRYPTION_KEY` | chave Fernet | Cifra senhas de SNMP, SMTP, tokens e o backup. Sem ela nada sensível é gravado. |
| `DATABASE_URL` | `host=/var/run/postgresql dbname=synapse_admin` | PostgreSQL com TimescaleDB local (recomendado desde a instalação, §3.1). |
| `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_NAME`, `ADMIN_PASSWORD` | senha com 12+ caracteres | Criam o primeiro administrador no primeiro boot. Remova `ADMIN_PASSWORD` depois do primeiro login. |

Opcional: `SYNAPSE_ALLOWED_HOSTS` se o painel também for acessado por outro nome (IP fixo, DNS secundário, §3.4). `SESSION_COOKIE_SECURE` e `SYNAPSE_AGENT_API_TLS=1` já são o padrão e só mudam em instalação atrás de TLS externo; não toque em `SYNAPSE_STREAMLIT_BIND`/`SYNAPSE_AGENT_API_BIND` à mão no modo proxy (o instalador os define como `127.0.0.1`).

No modo proxy, **o acesso é sempre por `https://<PUBLIC_APP_URL>/`**. A porta 8501 escuta só em `127.0.0.1` (é o nginx quem recebe o navegador); abrir `https://servidor:8501` direto não funciona de propósito.

### 3.4 Hosts aceitos pelo painel (`SYNAPSE_ALLOWED_HOSTS`)

Requer Streamlit 1.68 ou mais recente (já fixado em `requirements.txt`; o launcher não inicia com versão anterior). O Streamlit aceita conexões (página e WebSocket da sessão) apenas dos hosts de uma lista interna, como defesa contra DNS rebinding. O launcher `run_https.sh` monta essa lista a cada inicialização:

1. os valores de `SYNAPSE_ALLOWED_HOSTS`, separados por vírgula, se a variável existir;
2. **sempre** o hostname de `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN` (e de `PUBLIC_APP_URL`, quando definida);
3. `localhost`, `127.0.0.1` e `[::1]`.

Exemplo com origem `https://synapse.empresa.local:8501` e `SYNAPSE_ALLOWED_HOSTS=controle.empresa.local`: a lista final é `controle.empresa.local,synapse.empresa.local,localhost,127.0.0.1,[::1]`.

| Regra | Detalhe |
|---|---|
| Formato | Apenas nomes ou IPs, sem `https://`, sem porta e sem barra final; separados por vírgula. Maiúsculas e minúsculas são equivalentes. |
| Obrigatório? | Não. Com a variável ausente, a lista é derivada da origem do gateway e do `PUBLIC_APP_URL`. |
| Quando usar | Para acessar o painel também por outro nome (DNS secundário, IP fixo do servidor, alias do nginx). |
| Alterar depois | Edite o `.env` e reinicie (`sudo systemctl restart synapse-admin`). O gateway e a API de agentes não dependem desta variável. |
| Remover um host | Apague-o da variável e troque `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN` para o host desejado. O host da origem não pode ser removido da lista. |
| Coringa | `*` é tecnicamente aceito pelo Streamlit, mas **desativa** a proteção anti DNS rebinding. Não use. |

**Sintoma de host não aceito:** o navegador abre a página, mas a sessão não conecta: a tela fica vazia e o log registra `Rejecting WebSocket connection with disallowed Origin or Host header: origin=https://HOST:8501, host=HOST:8501`. A página de HTML aparece porque o arquivo estático é servido antes da validação; o WebSocket da sessão é recusado.

**Solução:** confirme no navegador o endereço exato usado (inclusive a porta). Compare com `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN`; se for o mesmo, o host é aceito automaticamente. Se o acesso for por outro nome, acrescente-o em `SYNAPSE_ALLOWED_HOSTS` e reinicie. A auditoria `scripts/server_security_audit.py` sinaliza a lista quando ela não contém o host da origem.

```bash
# Conferir o endereço usado e a origem configurada
grep -E '^(SYNAPSE_ALLOWED_HOSTS|SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN|PUBLIC_APP_URL)=' /opt/Synapse/.env
# Depois de editar
sudo systemctl restart synapse-admin
sudo journalctl -u synapse-admin -n 20 --no-pager | grep -i "allowed\|streamlit"
```

### 3.5 Primeira inicialização e ativação de HTTPS

Garanta permissão de execução ao launcher e inicie o servidor:

```bash
chmod +x run_https.sh
./run_https.sh
```

O que acontece na primeira execução (sem certificado TLS em `tls/server.crt` e `tls/server.key`):
2. Como ainda não existe certificado TLS, o Streamlit sobe **somente em `http://127.0.0.1:8501`** para impedir exposição de login em texto claro pela rede.
3. Acesse `http://127.0.0.1:8501` (diretamente no servidor ou via túnel SSH `ssh -L 8501:127.0.0.1:8501 usuario@servidor`).
4. Faça login com o usuário administrador criado via `.env` e conclua o cadastro inicial do **MFA (TOTP)**.
5. Acesse **Configurações → Certificados HTTPS**:
   - **Produção / domínio próprio:** faça upload do certificado `fullchain.pem` e da chave privada correspondente (`.key`).
   - **Rede interna / VPN:** rode `sudo bash scripts/install_protection.sh` (ou use o menu acima) e aceite **"criar um autoassinado válido por 365 dias para o primeiro uso?"**: ele gera `tls/server.crt` e `tls/server.key` com o DNS ou IP do servidor no CN e no SAN (campo SAN).
6. Encerre (`Ctrl+C`) e execute `./run_https.sh` novamente. O launcher valida o par certificado/chave, aplica `chmod 600` na chave privada e sobe o painel em **HTTPS (`https://<IP-ou-DNS>:8501`)**, o gateway de cookie HttpOnly em `SESSION_COOKIE_GATEWAY_URL` e a API de agentes em **HTTPS (`https://<IP-ou-DNS>:8766`)**.
7. Libere no firewall a porta configurada do gateway e encaminhe-a para o processo `run_https.sh`. O gateway exige `Origin` idêntico a `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN` (incluindo porta quando não for 443); no acesso direto do passo 6, use `https://<IP-ou-DNS>:8501`. Se a origem estiver sem a porta `8501`, o navegador bloqueará a emissão do cookie e o login não sobreviverá ao reload. Atrás de proxy reverso, configure `PUBLIC_APP_URL` e `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN` com a mesma origem HTTPS pública (normalmente sem porta se o acesso externo usa 443). O launcher valida essa configuração antes de iniciar os serviços. O gateway não deve ser publicado em outro hostname que não o do painel.

> **Logs do Synapse (1.6.42):** depois de `sudo bash scripts/install_protection.sh`, todos os logs do Synapse ficam em `/var/log/synapse-admin` (dono `synapse`, diretório 0750): `security.log` (lido pelo fail2ban), `agent_api.log`, `agent_ingest_errors.log`, `session_cookie_gateway.log` e `session_control.log`, com rotação em `/etc/logrotate.d/synapse-admin`. Antes do instalador, ou sem permissão para gravar lá, o launcher usa `<pasta do projeto>/logs`. O painel continua no journald (`journalctl -u synapse-admin`). No primeiro uso, se faltar certificado, o instalador cria um autoassinado de 365 dias (CN = host público, SAN com o host, `localhost`, `127.0.0.1`, `::1` e os IPs da máquina; chave com `chmod 600`). Ele não sobrescreve certificado existente e não aparece no modo Let's Encrypt. Troque-o por um certificado válido antes de expor o servidor à internet.

---

## 4. Executar o servidor como serviço `systemd` no Linux

O pacote inclui as unidades `systemd/synapse-admin.service` e `systemd/synapse-backup-worker.service`. Instale-as no host (ajuste `/opt/Synapse` somente se o diretório da instalação for outro):

```bash
sudo chown -R synapse:synapse /opt/Synapse
sudo install -o root -g root -m 0644 systemd/synapse-admin.service /etc/systemd/system/
sudo install -o root -g root -m 0644 systemd/synapse-backup-worker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now synapse-admin.service
```

Se você ainda não instalou as unidades, o instalador de proteção (`sudo bash scripts/install_protection.sh`) cria as duas em `/etc/systemd/system/` com o usuário do `.env` e a pasta do projeto reais, e as habilita no boot.

O worker de backup agendado inicia junto com o serviço principal, consulta a configuração criptografada no PostgreSQL e para quando o serviço principal é parado. Comandos de operação:

```bash
sudo systemctl status synapse-admin.service
sudo systemctl status synapse-backup-worker.service
sudo systemctl stop synapse-admin.service
sudo systemctl start synapse-admin.service
```

`ExecStop` envia SIGTERM explicitamente ao processo principal. O launcher encerra os subprocessos e o systemd aguarda até 60 segundos antes de finalizar a parada.

### 4.1 Problemas comuns depois do `systemctl start`

| Sintoma | Causa | Solução |
|---|---|---|
| `systemctl status` mostra o serviço reiniciando a cada ~5 s e `ss -ltn` mostra 8766 e 8767, mas **não a 8501** | O Streamlit não subiu e o systemd o reinicia (`Restart=on-failure`). Veja o motivo no journal (abaixo). | Corrija a causa; 8766/8767 sobem antes e continuam ativos porque são processos independentes do launcher. |
| Journal com `PermissionError: [Errno 13] Permission denied: '/home/<usuario>/.streamlit/secrets.toml'` | O drop-in `90-hardening.conf` tem `ProtectHome=yes` (correto), mas o Streamlit procura o segredo do cookie em `~/.streamlit`. | Pacotes a partir deste (1.6.42) isolam o HOME em `<pasta do projeto>/.streamlit-home` e o drop-in define `Environment=HOME=<pasta do projeto>`. Reinstale o drop-in (abaixo). |
| Navegador mostra `Connection error — Cannot connect to Streamlit (HTTP status: 403)` **com o domínio certo**, painel e 8501 no ar | Versões anteriores do `deploy/nginx/synapse-admin.conf` tinham `location = /_stcore/health { allow 127.0.0.1; deny all; }`. O navegador consulta `/_stcore/health` ao abrir o painel e recebia o 403 do próprio nginx. | Pacotes a partir deste: o health check é encaminhado ao Streamlit (só responde `ok`). Troque o arquivo (abaixo). |
| Navegador mostra `Connection error — Cannot connect to Streamlit (HTTP status: 403)` | Também acontece ao abrir por IP, `localhost` ou outro nome: use exatamente `https://<PUBLIC_APP_URL>/`. | | O painel foi aberto por um endereço diferente de `PUBLIC_APP_URL` (IP, `localhost`, outro DNS) e o nginx responde 421 ("Endereço não aceito"); o Streamlit recusa o host pelo `allowedHosts`. | Abra exatamente `https://<PUBLIC_APP_URL>/`. Para usar outro nome, acrescente-o em `SYNAPSE_ALLOWED_HOSTS`, inclua-o no `server_name` do nginx e reinicie. |
| Navegador mostra `HTTP 503 … ainda está iniciando` | O nginx está de pé, mas a 8501 ainda não responde (reinício em andamento). | Aguarde alguns segundos e recarregue. Se persistir, é o caso da primeira linha. |
| Journal: `Nenhum par de certificado/chave foi encontrado` seguido de `ERRO: gateway de sessão local não ficou pronto; Streamlit não será iniciado` | Instalação protegida em modo **Let's Encrypt** sem o certificado interno do launcher: o nginx tinha o certificado do certbot, mas a 8501/8767 não. O gateway recusa origem `https://` com `Secure=false`. | Pacotes a partir deste: o instalador **sempre** cria o autoassinado de 365 dias para o launcher e o modo local do launcher não trava mais. Num servidor já instalado: `sudo bash scripts/install_protection.sh` (aceite o autoassinado) ou gere à mão: `sudo -u synapse openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes -keyout /opt/Synapse/tls/server.key -out /opt/Synapse/tls/server.crt -subj "/CN=<domínio>" -addext "subjectAltName=DNS:<domínio>,DNS:localhost,IP:127.0.0.1"` e `sudo systemctl restart synapse-admin`. |
| Journal: `ERRO: origem HTTPS inválida. Acesso direto exige SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN=https://HOST:8501; para proxy, configure PUBLIC_APP_URL...` | As três origens do `.env` não batem: no modo nginx `PUBLIC_APP_URL`, `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN` e `SESSION_COOKIE_GATEWAY_URL` precisam ser **todas** `https://<nome usado no navegador>` (sem porta); no acesso direto, a origem do cookie precisa ser `https://HOST:8501`. | Pacotes a partir deste: o launcher imprime o `motivo:` e os três valores (ex.: `proxy_nao_confere: PUBLIC_APP_URL (…) difere da origem do cookie (…)`), e o instalador no modo proxy **corrige** origens incompatíveis (com backup do `.env`). Ajuste à mão: `sudo systemctl stop synapse-admin; sed -i -E 's#^(PUBLIC_APP_URL|SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN|SESSION_COOKIE_GATEWAY_URL)=.*#\1=https://<domínio>#' /opt/Synapse/.env; sudo systemctl start synapse-admin` (e, se o nginx usa outro nome, mantenha o `server_name` igual). |
| `synapse-backup-worker` registra `backup_error UndefinedTable` no primeiro boot | O banco ainda não tem as tabelas (o painel as cria ao iniciar). | Pacotes a partir deste registram uma vez `backup_waiting_schema` em vez de repetir o erro a cada 30 s. |
| Rodando `./run_https.sh` à mão com `sudo` dá o mesmo `PermissionError` | `sudo` troca o usuário; o HOME continua apontando para uma pasta inacessível. | Use `sudo -u <dono do .env> ./run_https.sh` (o launcher já isola o HOME). |

Diagnóstico:

```bash
systemctl status synapse-admin --no-pager
sudo journalctl -u synapse-admin -n 80 --no-pager        # última causa do crash do Streamlit
ss -ltn | grep -E ':(8501|8766|8767)'                  # quem escuta e em qual endereço
systemctl show synapse-admin -p Environment -p ProtectHome
sudo -u synapse /bin/bash /opt/Synapse/run_https.sh      # primeiro plano: mostra o erro completo
```

Atualizar só o nginx num servidor já protegido:

```bash
sudo cp /etc/nginx/sites-available/synapse-admin.conf /root/synapse-nginx.conf.bak
sudo sed "s#/opt/Synapse#<pasta do projeto>#g" deploy/nginx/synapse-admin.conf \
  | sudo tee /etc/nginx/sites-available/synapse-admin.conf >/dev/null
sudo nginx -t && sudo systemctl reload nginx
```
(confira o `server_name` e os caminhos do certificado no `.env`; o instalador faz o mesmo com backup)

Atualizar só o drop-in num servidor já protegido (o instalador também faz isso, mas o modo direto com perguntas pode ser evitado):

```bash
sudo mkdir -p /etc/systemd/system/synapse-admin.service.d /etc/systemd/system/synapse-backup-worker.service.d
sudo sed "s#/opt/Synapse#<pasta do projeto>#g" deploy/systemd/synapse-admin.service.d/90-hardening.conf \
  | sudo tee /etc/systemd/system/synapse-admin.service.d/90-hardening.conf >/dev/null
sudo sed "s#/opt/Synapse#<pasta do projeto>#g" deploy/systemd/synapse-backup-worker.service.d/90-hardening.conf \
  | sudo tee /etc/systemd/system/synapse-backup-worker.service.d/90-hardening.conf >/dev/null
sudo install -d -m 0700 -o synapse -g synapse /opt/Synapse/.streamlit-home
sudo systemctl daemon-reload && sudo systemctl restart synapse-admin
```

---

## 5. Instalação no Windows (uso local ou atrás de proxy reverso)

```powershell
cd C:\SynapseAdmin
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
# Edite .env com APP_ENCRYPTION_KEY e ADMIN_PASSWORD
```

Para executar localmente:

```powershell
$env:DATABASE_URL = "postgresql://synapse_admin:SENHA@127.0.0.1:5432/synapse_admin"
$env:SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN = "http://127.0.0.1:8501"
$env:SESSION_COOKIE_GATEWAY_URL = "http://127.0.0.1:8767"
$env:SESSION_COOKIE_GATEWAY_BIND = "127.0.0.1"
$env:SESSION_COOKIE_GATEWAY_PORT = "8767"
$env:SESSION_COOKIE_SECURE = "false"
Start-Process -NoNewWindow .\.venv\Scripts\python.exe -ArgumentList "session_cookie_gateway.py --database `"$env:DATABASE_URL`""
\.venv\Scripts\streamlit.exe run app.py --server.address 127.0.0.1 --server.port 8501 --server.enableCORS true --server.enableXsrfProtection true
```

O gateway local deve permanecer ativo junto ao Streamlit. Para acesso remoto, não use essa configuração HTTP; instale TLS e configure origem e URL HTTPS como descrito para Linux.

Se precisar da API de agentes Go ou dos workers em paralelo no Windows, inicie em serviços separados (ex.: via NSSM ou Agendador de Tarefas):
- `.\.venv\Scripts\python.exe agent_api.py`
- `\.venv\Scripts\python.exe backup_worker.py --database "$env:DATABASE_URL"`

> Para acesso remoto no Windows, nunca exponha o Streamlit diretamente em HTTP. Configure HTTPS no próprio Streamlit (`--server.sslCertFile` e `--server.sslKeyFile`) ou publique atrás de um proxy reverso TLS (Nginx/Caddy/IIS) com `SESSION_COOKIE_SECURE=true` no `.env`.

---

## 6. Checklist de configurações iniciais no painel

Após ativar o HTTPS e autenticar como administrador, siga esta ordem para deixar o sistema pronto para operação:

1. **Ativar e guardar códigos de recuperação do MFA:** no primeiro login, escaneie o QR Code no aplicativo autenticador (Google Authenticator, Authy, FreeOTP, Bitwarden etc.) e guarde os códigos de recuperação em local seguro (eles são exibidos uma única vez).
2. **Cadastrar sua empresa (`Configurações → Minha Empresa`, só administrador):** informe razão social, nome fantasia, CNPJ, telefone, e-mail e endereço. Esses dados alimentam relatórios e propostas comerciais.
3. **Personalizar relatórios (`Relatórios → Personalização do relatório`):** envie o logo da empresa (PNG/JPEG até 2 MB) e defina o título padrão dos PDFs. O mesmo logo será reaproveitado nas propostas e nos relatórios de monitoração.
4. **Configurar Backup automático (`Configurações → Backup e restauração`):**
   - Defina periodicidade (**semanal** ou **mensal**), pasta local absoluta de destino, máximo de cópias, prazo de retenção (até 5 anos) e cota de espaço em MB (o alerta dispara ao atingir 90%).
5. **Configurar e-mail de envio (`Configurações → Email do sistema`):** configure SMTP (senha/token de aplicativo, OAuth2 genérico, Microsoft 365 com OAuth2 ou Google com OAuth2 — os dois últimos já vêm com servidor, porta, TLS, URL do token e escopo preenchidos) se desejar enviar propostas, alertas financeiros, notificações de chamados ou alertas de monitoramento por e-mail. A tela única **Contas SMTP e ativação** permite cadastrar várias contas e ligar ou desligar cada uma na coluna **Ativa** (só administradores). Os envios usam a primeira conta ativa atribuída ao usuário ou, depois, a de “Todos”; sem conta ativa, os envios ficam desligados. Use **Validar configuração** (testa conexão e autenticação) e **Enviar e-mail de teste** escolhendo a conta e o destinatário.
6. **Configurar Telegram (`Configurações → Configuração do Telegram`):** opcional; crie uma ou mais configurações nomeadas (token do bot + Chat ID numérico de grupo ou conversa) e valide com **Enviar mensagem de teste**.
7. **Configurar Chamados por E-mail (`Configurações → Chamados por Email`):** opcional; escolha **Conta comum**, **Google**, **Microsoft 365** ou **OAuth2 genérico**, defina o intervalo automático (2, 5, 10, 15 ou 20 minutos), salve e clique em **Testar conexão IMAP**. O launcher padrão inicia o worker inline com proteção contra polling duplicado. Após persistir as mensagens, elas são marcadas como lidas e movidas para **Chamados Processados** (criada quando ausente); confira as permissões IMAP da conta para criar/mover mensagens.
8. **Configurar Notificações Internas (`Configurações → Notificações internas dos Chamados`):** selecione os perfis de Telegram e a lista de destinatários internos de e-mail para eventos de chamados.
9. **Criar contas de usuários (`Configurações → Usuários`):**
   - Crie contas individuais com perfil **Administrador**, **Usuário** (`operator`), **Visualizador** (`viewer`) ou **Visualizador de painéis**.
   - Para perfis comuns, defina tempo máximo de inatividade (5 a 35 minutos), permissões por módulo, permissões especiais (revelar senhas, excluir registros, registrar atividade por chamado, administrar chamados), escopo restrito de clientes (se aplicável) e Chat ID Telegram individual. O Visualizador de painéis acessa somente os dois painéis de monitoração; **Não deslogar por ociosidade** vem marcado por padrão e pode ser desmarcado para aplicar o limite da conta.
10. Em **Configurações → Backup e restauração**, informe uma senha de criptografia para novos backups automáticos. A senha fica cifrada nas configurações. Uma troca afeta arquivos futuros; para restaurar backups existentes, use a senha da criação correspondente. Deixe os dois campos vazios para manter a senha atual.

## 6.1 Atualizar a proteção ao instalar uma versão nova

A partir da 1.6.43, a proteção do servidor (nginx, fail2ban, sysctl, logrotate, endurecimento do systemd) se atualiza sozinha depois de trocar o código. Na primeira execução (ou no fim do `install_protection.sh`) é criado o timer **`synapse-protection-update.timer`**, que roda todo dia e aplica o que mudou no `deploy/`. Assim, depois de substituir os arquivos por uma versão nova, a proteção é atualizada em até 24 h, sem reiniciar o servidor.

Para aplicar na hora, ou ver o que falta:

```bash
cd /opt/Synapse
sudo bash scripts/update_protection.sh --status    # instalada x versão do pacote, timer ativo
sudo bash scripts/update_protection.sh             # aplica se o pacote mudou (não pergunta nada)
sudo bash scripts/update_protection.sh --force     # reaplica mesmo sem mudança
sudo bash scripts/update_protection.sh --dry-run   # mostra o que faria
```

O script não mexe em firewall, `.env`, banco nem dados. Ele repõe as configurações do pacote e **instala o que faltar** (novos filtros e jails do fail2ban, `synapse_access80.log`, `90-synapse-hardening.conf`, logrotate, drop-ins de endurecimento, serviço do timer). As decisões locais são mantidas:

| Configuração local | Como é preservada |
|---|---|
| Domínio e certificado do nginx (próprio ou Let's Encrypt) | Lidos do `synapse-admin.conf` em uso e reaplicados no modelo novo |
| Agentes na 443 (`/api/agent/`) ou na 8766 | O bloco continua como estava |
| Perfil de agentes do `tune_for_agents.sh` | Linhas `# synapse-tune:` copiadas do arquivo atual |
| `ignoreip` (rede confiável), `banaction = ufw`, `logpath` do `security.log` | Copiados do `jail.d/synapse.local` atual |

Antes de cada troca, o arquivo atual vai para `/root/synapse-protection-update-<data>/`; se o `nginx -t` falhar, a configuração anterior volta e o nginx não é recarregado. O nginx é recarregado sem cortar conexões e o fail2ban é recarregado (não reiniciado); o `synapse-admin` só é reiniciado quando o endurecimento da unidade mudou. O log fica em `/var/log/synapse-admin/protection-update.log`. O fail2ban ausente é instalado com `apt-get install -y fail2ban` (use `--no-packages` para não instalar pacotes).

O proxy reverso nginx **não** é criado pelo script de atualização: ele exige decidir modo de acesso, firewall e certificado. Se o servidor estiver em modo direto ou sem nginx, o script avisa e indica `sudo bash scripts/install_protection.sh`. Depois de um `tune_for_agents.sh`, a marca da proteção continua válida: um perfil novo é preservado na próxima atualização.



**Atualização da proteção sem reinstalar (`scripts/update_protection.sh`).** O `install_protection.sh` é interativo (modo de acesso, firewall, certificado) e não serve para atualizar. O novo `update_protection.sh` não pergunta nada: compara a impressão digital de `deploy/` com `/etc/synapse-admin/protection.stamp` e, se mudou, repõe nginx (`synapse-admin.conf` re-renderizado com o domínio/certificado atuais, `00-synapse-http.conf`, `synapse-proxy.conf`), filtros e jail do fail2ban (mantendo `ignoreip`, `banaction = ufw` e logpath), e instala o que faltar (sysctl, logrotate, drop-ins systemd). Backup em `/root/synapse-protection-update-<data>`, rollback se `nginx -t` falhar, `--status`, `--force`, `--dry-run`, `--no-restart`, `--no-packages`. Timer diário `synapse-protection-update.timer` (criado também pelo `install_protection.sh`) aplica sozinho depois de cada troca de versão. Seção 6.1 da INSTALACAO.## Notas da versão 1.6.43

**Ataques ao servidor recém-público e regras por comportamento.** Os logs de 29–30/12/2026 mostraram só varreduras: TLS enviado à porta 80, `CONNECT` (proxy aberto), `/MGLNDD_...`, `/.git`, `/.svn`, `/actuator`, `/wordpress`, navegadores falsos em nuvem e o worm React2Shell/Lilith. Como os IPs mudam, as regras passam a olhar o **comportamento** da requisição, não endereços fixos. O nginx ganhou um mapa `$synapse_probe` (00-synapse-http.conf) avaliado no server: 444 nas portas 80, 443 e 443 padrão. A porta 80 agora registra em `/var/log/nginx/synapse_access80.log` (formato lido pelo fail2ban). O `return 308` da porta 80 saiu do nível do server para `location /`, porque antes ele impedia o desafio ACME do Let's Encrypt. No fail2ban, as jails `synapse-exploit` e a nova `synapse-scan` (TLS na 80, `CONNECT`, `GET http://`, `MGLNDD_`, métodos que o Synapse não usa) banem por uma semana em todas as portas; `synapse-nginx` passou a contar 421 e 444 e todas leem os dois logs. Não há whitelist de IP do administrador: as regras valem para qualquer origem e não afetam navegação legítima (testado). Ver SEGURANCA_SERVIDOR_ANTIATAQUES §5.1 e §5.2.

**Limite de conexões dos estáticos (nginx).** O primeiro carregamento do painel pede dezenas de arquivos `/static/js/...`; com o teto do websocket (30 conexões por IP) o navegador recebia `limiting connections by zone "synapse_conn"` e a tela quebrava. Agora `/static/` tem `limit_conn 96` e `burst 200`, `/_stcore/health` tem 16, e as recusas de limite respondem 429. Substitua `synapse-admin.conf` e rode `nginx -t && systemctl reload nginx`.

**Anexo recebido por e-mail não troca a marcação de arquivo existente.** `persist_attachment(..., keep_existing_scope=True)` é usado pela importação: se o cliente devolve um arquivo idêntico a um já anexado (interno do técnico ou “vai ao cliente”), ele continua com a marcação e o autor originais (`ON CONFLICT DO NOTHING`). Só o upload feito pelo operador troca a marcação.

**Analisador de logs (`scripts/analyze_access_log.py`).** Classifica cada IP dos logs do nginx como malicioso, suspeito ou normal por comportamento (sonda, TLS na 80, proxy aberto, MGLNDD, método inválido, User-Agent de varredor), lista os erros de sistema de uma conexão válida (`--trust IP`) e sugere ou executa o ban na jail certa (`--ban [--yes]`). No log enviado, o IP do administrador só teve `/_stcore/health` 403 às 21:51:44, que era o defeito do nginx corrigido na 1.6.42 (health não encaminhado); nenhum outro erro de sistema.

**Dimensionamento para 600 agentes (padrão) e mais (`scripts/tune_for_agents.sh`).** A configuração do nginx separa os limites do navegador (`location /`: 30 conexões e 15r/s por IP) dos agentes (`/api/agent/`: upstream `synapse_agent_api` com keepalive, `max_conns=256`, 300 conexões e 40r/s por IP — o suficiente para 600 agentes atrás de um único NAT). O comando `sudo bash scripts/tune_for_agents.sh 800|1000|1200|2000|2000+` ajusta nginx (worker_connections, limites, upstream), systemd (threads, conexões, fila, `LimitNOFILE`, `MemoryMax`), kernel (sysctl) e PostgreSQL/TimescaleDB (`max_connections`, memória, workers), com backup e rollback se o `nginx -t` falhar. A API de agentes ganhou `GET /api/agent/v1/health` (sem banco, sem dados) para `--bench` e monitoramento. Tabela completa em SEGURANCA_SERVIDOR_ANTIATAQUES §9.4.

**Para atualizar o servidor:**

```bash
# 1. nginx (sempre)
sudo cp synapse-admin.conf /etc/nginx/sites-available/synapse-admin.conf   # com o seu domínio e certificado
sudo cp synapse-http.conf /etc/nginx/conf.d/00-synapse-http.conf
sudo cp synapse-proxy.conf /etc/nginx/snippets/synapse-proxy.conf
sudo nginx -t && sudo systemctl reload nginx

# 2. fail2ban
sudo cp fail2ban/filter.d/*.conf /etc/fail2ban/filter.d/
sudo cp fail2ban/jail.d/synapse.local /etc/fail2ban/jail.d/   # se ainda não tiver o logpath da porta 80
sudo touch /var/log/nginx/synapse_access80.log
sudo fail2ban-client -t && sudo systemctl restart fail2ban

# 3. conferir
sudo python3 scripts/analyze_access_log.py --hours 24
sudo fail2ban-client status synapse-exploit && sudo fail2ban-client status synapse-scan
# banir agora os IPs do log de 29–30/12 (regra de comportamento já os pegaria na próxima sonda)
for ip in 15.204.221.106 45.138.12.88 69.164.216.75 212.102.40.218 172.236.228.197 147.185.132.106 185.242.226.112 45.130.203.151 20.40.233.159 51.8.81.40 138.2.225.106 34.158.51.50; do
  sudo fail2ban-client set synapse-exploit banip $ip || sudo fail2ban-client set synapse-scan banip $ip
done

# 4. capacidade (opcional, depois do teste de carga)
sudo bash scripts/tune_for_agents.sh --show
```

## Notas da versão 1.6.42

**Bloqueio de varreduras de exploit.** Um worm (React2Shell/Lilith) procurou `/@fs/proc/self/environ`, `/_next/...`, `wp-login.php` etc. minutos depois do servidor ficar público e recebia 200 (página inicial, sem vazamento). O nginx agora fecha essas rotas com 444 e a nova jail `synapse-exploit` do fail2ban bane o IP por 1 semana após 2 tentativas (ver SEGURANCA_SERVIDOR_ANTIATAQUES §5.1).

**systemd: painel não sobe com o endurecimento (8501 ausente, HTTP 403).** Com o drop-in `90-hardening.conf`, o serviço subia com a API de agentes (8766) e o gateway de cookie (8767), mas o Streamlit (8501) morria em loop com `PermissionError: /home/<usuario>/.streamlit/secrets.toml`: o Streamlit 1.68 procura `~/.streamlit/secrets.toml` (segredo do cookie) e `ProtectHome=yes` bloqueia `/home`. O launcher agora isola `HOME`, `XDG_CONFIG_HOME` e `XDG_DATA_HOME` em `<pasta do projeto>/.streamlit-home` (0700, criado pelo dono do serviço; o instalador também o cria) e os drop-ins definem `Environment=HOME=<pasta do projeto>` e são renderizados com a pasta real (antes gravavam `/opt/Synapse` fixo). O `Connection error … HTTP status: 403` do navegador era outro efeito: o painel acessado por um endereço diferente do `PUBLIC_APP_URL` (também no `run_https.sh` manual). O nginx ganhou um `default_server` na 443 que responde 421 com a mensagem "acesse https://<SEU-DOMINIO>", e as falhas 502/503/504 mostram uma página "o painel ainda está iniciando" em vez do erro do navegador. No modo Let's Encrypt, o instalador agora também cria o certificado interno do launcher (autoassinado de 365 dias): antes, sem ele, a 8501 não subia (`gateway de sessão local não ficou pronto`); no modo sem certificado, o launcher usa origens `http://127.0.0.1` e mostra o log do gateway se ele falhar; com origens incompatíveis, o journal mostra o motivo exato e os três valores lidos (e o instalador no modo proxy corrige o `.env`, com backup). O worker de backup espera as tabelas sem repetir o erro. O nginx bloqueava o `/_stcore/health` (ping do Streamlit) e o navegador mostrava "Cannot connect to Streamlit (HTTP status: 403)"; agora ele é encaminhado. O instalador confere, no final, se 8501, 8766 e 8767 estão escutando e, no modo proxy, se o nginx está ativo. Ver §3.3.1 (mínimo do `.env`), §4.1 (problemas comuns) e SEGURANCA_SERVIDOR_ANTIATAQUES §11.

**Instalador de proteção: serviço, Let's Encrypt e fail2ban.** O instalador agora cria `/etc/systemd/system/synapse-admin.service` e `synapse-backup-worker.service` quando faltam (usuário do `.env`, pasta do projeto, `run_https.sh` executável) antes de aplicar os drop-ins de endurecimento. No Let's Encrypt ele pergunta domínio, e-mail e se deve preparar agora: sobe o nginx só com HTTP, libera a 80 e emite o certificado com o certbot, antes de fechar as outras portas. Se o nginx ou o certificado falhar, o `.env` volta aos binds `0.0.0.0` e o acesso direto continua. Os logs do Synapse passam a ser criados antes do fail2ban, que também recebe todos os arquivos de log das jails já criados (sem eles não iniciaria), e o instalador confere se o serviço subiu.

**Liberar bloqueio de login manualmente.** Em Configurações → Usuários, a caixa **Bloqueios ativos · liberar manualmente** lista contas e origens bloqueadas pelo próprio sistema (tentativas de senha/MFA), com tempo restante, falhas e botões **Desbloquear** (por linha) e **Desbloquear todos** (com confirmação). Só o administrador vê a caixa. O IP é exibido quando aparece em `security.log`; a comparação é feita recifrando os IPs do log com a mesma chave, sem gravar nada. Comando equivalente: `sudo -u synapse .venv/bin/python scripts/unlock_login.py list|unlock --user <usuário>|--ip <IP>|--all --yes`. Não há migração. Bans do fail2ban continuam sendo removidos com `fail2ban-client set synapse-security unbanip <IP>`.

**Instalador de proteção (`scripts/install_protection.sh`).** Os menus voltam a respeitar a resposta digitada: antes, a pergunta e as opções eram gravadas junto com a resposta, o número digitado era ignorado e o script aplicava sempre o padrão. Agora a pergunta aparece com as opções, mostra `-> escolhido: ...` e recusa letras com aviso; digite só o número (Enter usa o padrão). Em sim/não, `[S/N]` indica padrão não. O script também não encerra mais em silêncio quando o `.env` não tem `SYNAPSE_LOG_DIR`, e o modo direto avisa que as portas 22, 8501, 8766 e 8767 ficam restritas à rede confiável. Com iptables, o instalador cria e habilita `synapse-firewall.service`, que recarrega `/etc/iptables/rules.v4` no boot sem depender do pacote `iptables-persistent`. No primeiro uso, quando o certificado TLS ainda não existe, ele pergunta e cria um **autoassinado válido por 365 dias** (modo direto ou proxy com certificado próprio), em `tls/server.crt`/`tls/server.key` ou nos caminhos de `TLS_CERT_PATH`/`TLS_KEY_PATH`; certificado existente não é tocado e o Let's Encrypt dispensa essa etapa.

**Tema do perfil x tema do Streamlit.** O seletor **⋮ → Theme (System/Light/Dark)** do próprio Streamlit continua funcionando, mas o menu ⋮, as dicas de ajuda (tooltips), as notificações de aviso (toasts), o indicador "Running" e a barra de ferramentas de cada elemento agora seguem a paleta do perfil (Personalizar Interface → Tema/Paleta). Antes, esses elementos do Streamlit usavam cores claras fixas com o texto do perfil, e no modo Escuro a dica saía branca sobre branco. Não há migração; vale para todos os perfis.
 Os gráficos (Plotly) também seguem a paleta do perfil (eixos, legendas, títulos, balões de hover, barra de ferramentas e bloco de código).

**Administração só para o administrador.** Em Monitoração → Administração → Agentes, chaves e SNMP, as subabas **Alertas e regras** (limiares, comportamento, notificações e integração de chamados) e **Segurança (SCA)** (perfis, agendamento e resultados globais) aparecem somente para o administrador. Operador com edição continua vendo **Agentes e SNMP** e **Coleta e descoberta**. O resultado de SCA de cada máquina continua em Detalhes da máquina para quem tem acesso à monitoração.

**Regras de limiar por itens numéricos.** Em Monitoração → Administração → Alertas e regras → Regras de limiar, além da regex, o formulário oferece **Itens numéricos monitorados (opcional)**: itens fixos (CPU, RAM, swap, TCP, todos os discos), discos já vistos e cada métrica numérica de plugins e scripts reportada pelos agentes (nativos ou próprios; novos entram sozinhos após o primeiro reporte). A regra vence o limiar da máquina, vale para todos os hosts que tenham o item, em qualquer cliente, e é ignorada nos hosts sem ele; com itens escolhidos, a regex é ignorada. Sem nenhuma regra cadastrada, o ingest paga só uma consulta leve. A nova coluna `monitoring_threshold_rules.item_keys` é criada automaticamente no start (`ADD COLUMN IF NOT EXISTS`), sem ação manual.

Histórico das ocorrências e retorno do operador na aba Monitoração → Previsões, sem modelo de IA. As tabelas novas (`prediction_events`, `prediction_feedback` e `prediction_misses`, para falhas sem aviso) são criadas automaticamente na primeira análise; não há migração manual. As previsões que já existem começam o histórico na próxima análise (a automática a cada 15 min ou **Executar análise agora**). Um sinal que vai e volta continua no mesmo incidente enquanto o retorno for menor que *Reunião de reaparições* (padrão 24 h) e for do mesmo host e do mesmo sinal (nas anomalias, que mudam de sinal a cada hora, o dia e a hora saem da chave; nos demais sinais, como cada verificação SMART, continuam fazendo parte dela); as contagens de qualidade usam incidentes e o acerto soma Procedeu e Mitigado. O chamado anotado é indício (ligado pelo host). O desfecho (Procedeu / Alarme falso / Mitigado) é gravado por usuário com permissão de edição na monitoração; a qualidade e o CSV ficam restritos ao administrador. O histórico **não é apagado** por padrão: a limpeza de 90 dias continua valendo só para estatísticas horárias e previsões encerradas. Para apagar ocorrências encerradas antigas, use Previsões → Configuração → **Retenção do histórico de ocorrências (dias)**. Cada ocorrência ocupa cerca de 2 KB, então planeje a retenção quando o banco crescer (800 hosts com cerca de 5 ocorrências por dia somam uns 3 GB por ano). Operadores também registram "falhas sem aviso" (incidentes que aconteceram sem previsão); sem isso, os dados não mostram o que as regras deixam passar. Os CSVs exportam todos os clientes, então guarde os arquivos com cuidado. Os agentes não mudam (1.6.7). Anexos recebidos por e-mail passam a ser importados no chamado como **Recebido do cliente**, com a mesma validação do upload manual; não há migração manual (o `CHECK` de `ticket_attachments.scope` é ampliado no primeiro boot).

## Notas da versão 1.6.41

Preparação para a tradução do sistema; a interface continua em português. Nenhuma migração: status de chamados e etapas do CRM continuam gravados com os mesmos valores e os mesmos `CHECK`. As respostas por e-mail passam a usar o assunto `[SA-#N] <assunto>`; respostas a assuntos antigos `[Chamado #N]` continuam indo para o chamado certo. Recomenda-se instalar a fonte com caracteres chineses para os PDFs: `sudo apt install fonts-noto-cjk` (Debian/Ubuntu) ou `sudo dnf install google-noto-sans-cjk-fonts` (RHEL/Fedora). Sem ela, os PDFs voltam à Helvetica, como antes. Idioma de datas e moeda: variável `SYNAPSE_LOCALE` (`pt_BR` padrão, `en_US`, `es_419`, `zh_CN`), no ambiente do serviço Streamlit. Os agentes não mudam (1.6.7).

## Notas da versão 1.6.40

Nova aba **Monitoração → Previsões** com análise preditiva puramente estatística (regressão linear de médias diárias para disco/RAM/CPU, anomalias por mediana e MAD agrupadas por dia da semana e hora, avisos SMART, sinais operacionais e causa provável), sem IA generativa e sem chamadas externas. As tabelas novas (`monitoring_hourly_stats`, `monitoring_predictions`, `predictive_settings`, `predictive_runs`) são criadas automaticamente na conexão da telemetria na primeira análise; não há migração manual. O worker roda junto com o painel e usa advisory lock do PostgreSQL, então múltiplas réplicas não duplicam a análise. Na primeira execução ele agrega todo o histórico dentro da janela de retenção (padrão 90 dias), o que pode levar alguns minutos com muitos hosts; depois cada execução processa só as coletas novas (a cada 15 minutos por padrão). Se preferir rodar o worker separado, defina `SYNAPSE_DISABLE_INLINE_PREDICTIVE_WORKER=1` no painel e crie um serviço systemd rodando `python predictive_worker.py` com o mesmo ambiente e banco (marque também `SYNAPSE_PREDICTIVE_WORKER_MANAGED=1` nesse serviço). O relatório de SLA ganha as colunas **Margem até a meta** e **Risco 7 dias** na tela e no PDF, e podem ser desligadas em Previsões → Configuração. Os agentes não mudam (1.6.7).

## Notas da versão 1.6.39

Somente interface, sem migração e sem ação manual. Dashboards personalizados ganham os modelos "Semáforo — Status de todos os hosts do cliente" e "Tabela — Status de todos os hosts do cliente", com escolha dos hosts (agente ou SNMP). Na Visão Geral em tela cheia, os indicadores do topo deixam de sobrepor os cartões. O PDF do SLA agora cabe na margem da página (tabela em paisagem A4 com colunas proporcionais e quebra de linha). Os agentes não mudam (1.6.7).

## Notas da versão 1.6.38

Somente interface, sem migração e sem ação manual. No modo de edição, cartões e marcadores ficam onde foram soltos até **Salvar layout**/**Salvar dashboard**, e a grade já mostra o layout salvo logo após salvar. Os botões Auto-organizar e Guardar rascunho foram removidos. Sair da tela cheia volta à Monitoração (página, aba e rolagem anteriores) sem deixar a área em branco. Os agentes não mudam (1.6.7).

## Notas da versão 1.6.37

Somente interface, sem migração e sem ação manual: no modo de edição, cartões e marcadores só ficam onde foram soltos e nada é gravado até **Salvar layout**/**Salvar dashboard**. Se estiver editando um painel, a atualização automática fica pausada; ela volta ao sair da edição. Os agentes não mudam (1.6.7).

## Notas da versão 1.6.36

Somente interface: os campos **Filtro de hostname** e **Expressão de hostname** (Monitoração → Visão Geral → **Filtros de hosts**) agora ficam lado a lado, alinhados pela base, em qualquer resolução. Nenhuma ação manual, nenhum dado alterado e os agentes não mudam (1.6.7).

## Notas da versão 1.6.35

Mudança interna, sem ação manual: o sistema passou a separar o **valor** (código usado pela lógica) do **rótulo** (texto mostrado na tela). Navegação do menu, filtros de empresa, prioridade de chamados, perfil de usuário, eventos do Telegram, modo de tempo da atividade, filtros de relatórios, CRM, filtros de hostname dos dashboards, escopo e tipo das janelas de manutenção, alvos SNMP e período do SLA passam a comparar códigos internos (`ui_labels.py`), definidos em um único lugar. As telas não mudaram. Sessões abertas durante a atualização são convertidas automaticamente (não é preciso sair e entrar de novo). Nenhum dado do banco foi alterado ou migrado. Os agentes não mudam (1.6.7). Um teste automático (`tests/test_label_value_separation.py`) impede que um texto de tela volte a ser usado como valor.

## Notas da versão 1.6.34

Nenhuma ação manual: ao subir a versão, o servidor acrescenta automaticamente as colunas `recurrence` (default `weekly`), `month_days` e `snmp_targets` (default vazio = host inteiro) à tabela `telemetry.monitoring_maintenance_windows` (`ALTER TABLE ... ADD COLUMN IF NOT EXISTS`). Janelas antigas continuam semanal nos dias da semana já gravados. Os agentes não mudam (1.6.7). Para trocar uma janela existente para diária ou mensal, use o formulário **Nova janela de manutenção** (a antiga pode ser encerrada com **Encerrar agora**).

## Notas da versão 1.6.33

Atualize o servidor com `python3 -m venv` (ou o venv existente), rode `pip install --upgrade pip` e depois `pip install -r requirements.lock`. As dependências principais subiram de versão maior (`cryptography` 51, `pandas` 3, `reportlab` 5, `plotly` 7); reinstale o venv se a instalação antiga estiver em Python 3.10 ou 3.11, porque esta versão exige **Python 3.12+**. Não há migração de banco nem comando manual: as regras de limiar e de comportamento passam a valer também para os problemas gravados a cada telemetria (host, rótulo e tipo de item são gravados junto com o problema), sem tabelas novas. Os agentes continuam na versão 1.6.7; os binários distribuídos foram recompilados com Go 1.27.5 e o servidor oferece a atualização normalmente pela aba **Agentes**.

## Notas da versão 1.6.32

- **Nada a fazer no banco**: nenhuma migração ou índice novo. As tabelas `telemetry.monitoring_behavior_rules` (se usada) já guardam as novas listas `snmp_targets`/`except_snmp_targets` dentro de `conditions_json`.
- **Administração → Agentes, chaves e SNMP** agora tem as subabas *Agentes e SNMP*, *Coleta e descoberta*, *Alertas e regras* e *Segurança (SCA)*. A aba aberta fica salva por sessão.
- **Checks nativos do agente** estão em *Modelos prontos Synapse › Checks nativos do agente*; o antigo menu *Catálogo de checks nativos* e *Descoberta de serviços · aprovação* não existem mais (o conteúdo foi incorporado a *Modelos prontos* e *Descoberta de itens*).
- **Regras de comportamento**: *Hosts (agente ou SNMP)* inclui alvos SNMP do cliente escolhido; *Exceto clientes* fica desabilitado com um único cliente.
- **Agentes**: o pacote continua com os binários compilados (`synapse-agent/`). Nenhuma mudança de protocolo.

## Notas da versão 1.6.31

A tabela `telemetry.monitoring_behavior_rules` (regras de comportamento) é criada automaticamente no primeiro acesso ao módulo de Monitoração; nenhum comando manual é necessário. A primeira inicialização após a atualização cria alguns índices adicionais (por data de coleta/criação) para a limpeza por retenção — em bases grandes, o PostgreSQL pode levar alguns minutos criando-os em segundo plano de acesso, sem bloquear leituras. A retenção agora apaga em lotes de 50 mil linhas por tabela por execução, mantendo transações curtas. Nenhum ajuste é necessário nos agentes.

## Notas da versão 1.6.30

A migração de `telemetry.monitoring_dashboards.dashboard_type` (do valor legado para `'map'`) e a criação das tabelas de operações de monitoração (`monitoring_problems`, reconhecimentos, janelas de manutenção, dependências, regras de limiar, gráficos salvos) são automáticas no primeiro acesso ao módulo de Monitoração. Os agentes devem ser atualizados para 1.6.7 (aba **Agentes**, Monitoração → Administração) para habilitar os checks nativos. Para os novos modelos REST/DNS/PowerShell/Graph, crie no host o arquivo protegido indicado no modelo (por exemplo `chmod 600 /etc/synapse-agent/fortigate.env`) com as variáveis `SYNAPSE_*_ENV` usadas pelos limiares.
