# Instalação do Servidor e Configurações Iniciais

Este guia descreve como instalar, proteger e realizar a configuração inicial do servidor **Synapse Admin** em ambiente Linux (recomendado para produção) ou Windows (uso local ou atrás de proxy reverso HTTPS).

---

## 1. Requisitos do servidor

- **Sistema operacional:** Linux 64 bits (`amd64` ou `arm64`, ex.: Debian 12+, Ubuntu 22.04+, Rocky/AlmaLinux 9+) recomendado para produção com `./run_https.sh`. Windows 10/11 ou Server é suportado para execução local ou atrás de proxy reverso TLS.
- **Python:** `3.10` ou superior com módulo `venv` e `pip`.
- **OpenSSL CLI:** obrigatório no Linux/macOS para validação automática do par de certificado/chave TLS pelo `./run_https.sh`.
- **Recursos recomendados:** 2 vCPUs, 2 GB de RAM (4 GB se houver muitos agentes simultâneos) e 10 GB livres em disco (acrescente espaço conforme a retenção desejada de backups automáticos e telemetria).
- **Go `1.24+` (opcional):** necessário apenas se você quiser recompilar os binários do `synapse-agent` a partir do código-fonte; os 8 binários pré-compilados já acompanham a pasta `synapse-agent/dist/`.

---

## 2. Portas de rede utilizadas pelo servidor

| Serviço | Variável no `.env` | Porta padrão | Bind padrão | Quem precisa acessar |
|---|---|---|---|---|
| **Interface Web (Streamlit)** | `PORT` | `8501` | `0.0.0.0` (com TLS) / `127.0.0.1` (sem TLS) | Navegadores dos administradores, operadores, visualizadores e (se `PUBLIC_APP_URL` configurado) clientes abrindo links de aceite de proposta. |
| **API de Agentes Go** | `SYNAPSE_AGENT_API_PORT` | `8766` | `127.0.0.1` (altere para `0.0.0.0` para receber agentes da rede) | Máquinas clientes com `synapse-agent` (tráfego de saída dos clientes para o servidor). |
| **API REST de Saúde** | `SYNAPSE_HEALTH_PORT` | `8765` | `127.0.0.1` | Monitoramento local ou servidor externo de monitoramento (exige `SYNAPSE_HEALTH_TOKEN` se o bind não for loopback). |

> **Atenção:** no `run_https.sh`, se `SYNAPSE_AGENT_API_BIND` não for definido no `.env`, a API de agentes escuta apenas em `127.0.0.1`. Para receber conexões de agentes em outras máquinas ou via VPN, descomente e defina `SYNAPSE_AGENT_API_BIND=0.0.0.0` no `.env`.

---

## 3. Instalação passo a passo no Linux

### 3.1 Preparar diretórios e ambiente virtual

```bash
# Exemplo usando /opt/synapse-admin
sudo mkdir -p /opt/synapse-admin
sudo chown -R "$USER":"$USER" /opt/synapse-admin
cd /opt/synapse-admin

# Extraia o ZIP distributivo ou clone o repositório Git nesta pasta
# unzip controle_clientes_atualizado.zip -d /opt/synapse-admin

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

> **Regra crítica de segurança:** guarde uma cópia da `APP_ENCRYPTION_KEY` em um cofre de senhas separado do servidor e fora dos backups do SQLite. Se a chave for perdida ou trocada, todas as senhas de acessos, tokens de Telegram, credenciais IMAP/SMTP, chaves dos agentes e campos cifrados do Financeiro ficarão irrecuperáveis.

### 3.3 Variáveis principais do `.env`

Edite `.env` e ajuste as variáveis conforme o ambiente:

```ini
# Obrigatórias na primeira inicialização
APP_ENCRYPTION_KEY=COLE_A_CHAVE_FERNET_GERADA_AQUI
BOOTSTRAP_ADMIN_USERNAME=admin
BOOTSTRAP_ADMIN_NAME=Administrador
ADMIN_PASSWORD=UseUmaSenhaForteComPeloMenos12Caracteres!

# Opcional: caminho do banco cadastral e do banco de telemetria
# DATABASE_PATH=/opt/synapse-admin/dados_clientes.sqlite3
# TELEMETRY_DB_PATH=/opt/synapse-admin/dados_clientes_telemetry.sqlite3

# Opcional: URL HTTPS pública usada nos links de aceite de propostas (sem barra final ou parâmetros)
# PUBLIC_APP_URL=https://synapse.suaempresa.com.br

# Opcional: marque true somente se o TLS terminar em proxy reverso (Nginx/Caddy/Traefik)
# SESSION_COOKIE_SECURE=true

# Opcional: chave dedicada para derivar a senha dos backups automáticos criptografados
# SYNAPSE_AUTO_BACKUP_KEY=GereOutraChaveForteSeparadaAqui

# API de Agentes Go (obrigatório ajustar BIND=0.0.0.0 para agentes remotos/VPN)
SYNAPSE_AGENT_API_ENABLED=1
SYNAPSE_AGENT_API_BIND=0.0.0.0
SYNAPSE_AGENT_API_PORT=8766
SYNAPSE_AGENT_API_TLS=1
SYNAPSE_TELEMETRY_RETENTION_DAYS=30

# API REST de saúde (/health/live e /health/ready)
SYNAPSE_HEALTH_API_ENABLED=1
SYNAPSE_HEALTH_BIND=127.0.0.1
SYNAPSE_HEALTH_PORT=8765
# Obrigatório se SYNAPSE_HEALTH_BIND não for 127.0.0.1 / ::1 / localhost
# SYNAPSE_HEALTH_TOKEN=DefinaUmTokenBearerForteAqui
```

Observações sobre o provisionamento inicial:
- `ADMIN_PASSWORD` precisa ter **no mínimo 12 caracteres** e só é lida quando o banco ainda não possui nenhum usuário cadastrado. Depois de criar o primeiro administrador, você pode remover `ADMIN_PASSWORD` do `.env`.
- Ao migrar um banco SQLite já existente para uma nova instalação, copie também a **mesma `APP_ENCRYPTION_KEY`** no `.env` do novo servidor.

### 3.4 Primeira inicialização e ativação de HTTPS

Garanta permissão de execução ao launcher e inicie o servidor:

```bash
chmod +x run_https.sh
./run_https.sh
```

O que acontece na primeira execução (sem certificado TLS em `tls/server.crt` e `tls/server.key`):
1. O script inicia automaticamente `ticket_worker.py`, `backup_worker.py`, `health_api.py` e `agent_api.py`, criando arquivos de log com permissão `0600`.
2. Como ainda não existe certificado TLS, o Streamlit sobe **somente em `http://127.0.0.1:8501`** para impedir exposição de login em texto claro pela rede.
3. Acesse `http://127.0.0.1:8501` (diretamente no servidor ou via túnel SSH `ssh -L 8501:127.0.0.1:8501 usuario@servidor`).
4. Faça login com o usuário administrador criado via `.env` e conclua o cadastro inicial do **MFA (TOTP)**.
5. Acesse **Configurações → Certificados HTTPS**:
   - **Produção / domínio próprio:** faça upload do certificado `fullchain.pem` e da chave privada correspondente (`.key`).
   - **Rede interna / VPN:** gere um certificado autoassinado válido por 365 dias informando o DNS ou IP do servidor (campo SAN).
6. Encerre (`Ctrl+C`) e execute `./run_https.sh` novamente. O launcher valida o par certificado/chave, aplica `chmod 600` na chave privada e sobe o painel em **HTTPS (`https://<IP-ou-DNS>:8501`)** e a API de agentes em **HTTPS (`https://<IP-ou-DNS>:8766`)**.

---

## 4. Executar o servidor como serviço `systemd` no Linux

Para manter o Synapse Admin ativo automaticamente após reinicializações do servidor, crie `/etc/systemd/system/synapse-admin.service`:

```ini
[Unit]
Description=Synapse Admin (Web, Workers e API de Agentes)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=synapse
Group=synapse
WorkingDirectory=/opt/synapse-admin
ExecStart=/opt/synapse-admin/run_https.sh
Restart=on-failure
RestartSec=5
UMask=0077

[Install]
WantedBy=multi-user.target
```

Ative e valide o serviço:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now synapse-admin.service
sudo systemctl status synapse-admin.service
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
.\.venv\Scripts\streamlit.exe run app.py --server.address 127.0.0.1 --server.port 8501
```

Se precisar da API de agentes Go ou dos workers em paralelo no Windows, inicie em serviços separados (ex.: via NSSM ou Agendador de Tarefas):
- `.\.venv\Scripts\python.exe agent_api.py`
- `.\.venv\Scripts\python.exe backup_worker.py --database dados_clientes.sqlite3`
- `.\.venv\Scripts\python.exe health_api.py`

> Para acesso remoto no Windows, nunca exponha o Streamlit diretamente em HTTP. Configure HTTPS no próprio Streamlit (`--server.sslCertFile` e `--server.sslKeyFile`) ou publique atrás de um proxy reverso TLS (Nginx/Caddy/IIS) com `SESSION_COOKIE_SECURE=true` no `.env`.

---

## 6. Checklist de configurações iniciais no painel

Após ativar o HTTPS e autenticar como administrador, siga esta ordem para deixar o sistema pronto para operação:

1. **Ativar e guardar códigos de recuperação do MFA:** no primeiro login, escaneie o QR Code no aplicativo autenticador (Google Authenticator, Authy, FreeOTP, Bitwarden etc.) e guarde os códigos de recuperação em local seguro (eles são exibidos uma única vez).
2. **Cadastrar sua empresa (`Minha Empresa`):** informe razão social, nome fantasia, CNPJ, telefone, e-mail e endereço. Esses dados alimentam relatórios e propostas comerciais.
3. **Personalizar relatórios (`Relatórios → Personalização do relatório`):** envie o logo da empresa (PNG/JPEG até 2 MB) e defina o título padrão dos PDFs. O mesmo logo será reaproveitado nas propostas e nos relatórios de monitoração.
4. **Configurar Backup automático (`Configurações → Backup e restauração`):**
   - Defina periodicidade (**semanal** ou **mensal**), pasta local absoluta de destino, máximo de cópias, prazo de retenção (até 5 anos) e cota de espaço em MB (o alerta dispara ao atingir 90%).
   - Execute também um primeiro backup manual criptografado (`.enc`) para validar o fluxo.
5. **Configurar e-mail de envio (`Configurações → Configuração de e-mail`):** configure SMTP (senha de aplicativo ou OAuth2) se desejar enviar propostas, alertas financeiros, notificações de chamados ou alertas de monitoramento por e-mail. Use o botão de envio de teste.
6. **Configurar Telegram (`Configurações → Configuração do Telegram`):** opcional; crie uma ou mais configurações nomeadas (token do bot + Chat ID numérico de grupo ou conversa) e valide com **Enviar mensagem de teste**.
7. **Configurar Chamados por E-mail (`Configurações → Chamados por Email`):** opcional; escolha **Conta comum**, **Google**, **Microsoft 365** ou **OAuth2 genérico**, defina o intervalo do worker (1 a 30 min), salve e clique em **Testar conexão IMAP**.
8. **Configurar Notificações Internas (`Configurações → Notificações internas de chamados`):** selecione os perfis de Telegram e a lista de destinatários internos de e-mail para eventos de chamados.
9. **Criar contas de usuários (`Configurações → Usuários`):**
   - Crie contas individuais com perfil **Administrador**, **Usuário** (`operator`) ou **Visualizador** (`viewer`).
   - Defina tempo máximo de inatividade (5 a 35 minutos), permissões por módulo, permissões especiais (revelar senhas, excluir registros, registrar atividade por chamado, administrar chamados), escopo restrito de clientes (se aplicável) e Chat ID Telegram individual.
10. **Executar a primeira autoauditoria (`Configurações → Auditoria`):** clique em **Auditar segurança do sistema** para confirmar permissões `0600` do SQLite/`.env`/TLS, integridade do banco e validade do certificado.
