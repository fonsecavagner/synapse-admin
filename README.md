# Synapse Admin

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

> [!TIP]
> 🍕 **Apoie o projeto.** Se você gostou do projeto, me pague uma pizza. **Pix:** `pix@vagnerfonseca.com.br` *Sua contribuição é bem vinda.*
>
> O Synapse Admin é desenvolvido de forma independente e distribuído gratuitamente sob a AGPL-3.0. Se ele economizou seu tempo ou ajudou a organizar sua empresa, considere uma contribuição. É opcional, sem contrapartida e não dá acesso a suporte ou licença comercial.

**Autor:** Vagner Fonseca. **Agradecimento:** melhorias e testes realizados com auxílio da Manus IA; direção do projeto, revisão e responsabilidade pela distribuição permanecem com o autor.

## Copyright and Licensing

Copyright (C) 2026 — Synapse Admin Project. All rights reserved to the respective copyright holder.
Synapse Admin is free software licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
You are free to use, study, modify and redistribute this software under the terms of the AGPL-3.0.
Any modified version made available for remote network interaction must comply with Section 13 of the GNU AGPL v3.0, including the obligation to provide access to its Corresponding Source Code.
**Commercial Licensing**
Commercial licensing options may be available directly from the copyright holder, subject to a separate written agreement.
For commercial licensing, partnerships, support and enterprise services, contact the copyright holder through the official project channels.
Official license: https://www.gnu.org/licenses/agpl-3.0.html

## O que é o Synapse Admin?

Synapse Admin é uma aplicação Python/Streamlit com PostgreSQL para prestadores de TI e empresas que precisam concentrar o atendimento e o inventário de seus clientes. Cadastros, chamados, credenciais, propostas, financeiro e monitoração ficam no mesmo painel, com usuários e escopos de clientes configuráveis.

Agentes Go opcionais enviam telemetria de máquinas Linux, Windows, BSD e macOS. Um agente coletor pode consultar equipamentos SNMP da rede local. O servidor não precisa iniciar conexões de verificação DNS/TCP/TLS/HTTP/SSH para esses clientes. A aba de API REST permite verificações HTTP locais pelo agente.

A distribuição é destinada à **instalação nova** e cria os schemas `app` e `telemetry`. Não inclui conversão de bancos legados. Todos os horários de exibição são do servidor, com seu fuso configurado.

## Módulos e menus

| Módulo | O que faz |
|---|---|
| **Visão Geral** | Indicadores e alertas de permissões dos cadastros disponíveis. |
| **Clientes** | Lista em cartões, busca, cadastro/edição, contato, documentos, contratos, SLA, domínios e dados fiscais. Nome de exibição usa empresa ou contato. |
| **Máquinas** | Inventário por cliente, identificador ID0001, SO/IP, serviços, atividades, virtualizadores/VM, tags e escolha agente/SNMP. |
| **Acessos** | Credenciais cifradas por máquina/cliente, cadastro/edição e revelação de senha somente para contas autorizadas, com auditoria. |
| **Chamados** | Fila com abas por categoria (padrão **Em aberto**), filtro Cliente salvo por usuário, abertura em tela própria, abas **Responder ao cliente** / **Nota interna** / **Atividade**, classificação em diálogo, linha do tempo etiquetada (Enviado ao cliente · Recebido · Interno · Sistema), anexos **Vai ao cliente/Interno**, estados/triagem, responsáveis, respostas prontas, SLA, importação IMAP, arquivamento e reabertura exclusiva de admin. |
| **Monitoração** | abas Visão Geral, Dashboards, Dispositivos (Painel Geral, Detalhes da Máquina e Dispositivos SNMP), Administração (agentes/chaves/SNMP e downloads) e Relatórios, com **filtro global de cliente salvo por usuário** e contagem unificada de hosts (agentes + SNMP). Inclui **Avaliação de Segurança (SCA)** executada pelo agente (CIS, SSG, STIG, HardeningKitty e vulnerabilidades CVE). |
| **CRM** | Oportunidades comerciais e Propostas com editor, modelos, link público e aceite. |
| **Financeiro** | Sete abas de acompanhamento manual: faturas/NFS-e, contratos/cobranças, lançamentos, OFX, conciliação, meios de pagamento e relatórios. |
| **Relatórios** | PDFs de cadastros, contratos, chamados, atividades por data (mais antigas primeiro por padrão) e monitoração autorizada. |
| **Configurações** | (admin) Minha Empresa, Usuários, HTTPS, auditoria, SMTP/assinaturas, chamados por email, campos/respostas, Telegram, notificações internas, backup/restauração e licenças. |

O menu muda com o perfil e as permissões. Configurações também permite escolher tema e paleta por usuário. Não há acesso por botão sem verificação no servidor.

## Dashboards, agentes e notificações

A aba Dashboards tem páginas **Grade** ou **Mapa**, por cliente, rascunho de edição e bloqueio para evitar sobrescrita. Podem ser rotativos, em tela cheia e nas proporções **16:9, 16:10, 21:9 e Full**, com rodapé da aplicação oculto e área de fundo transparente. O layout salvo usa itens já coletados e pode ser ajustado conforme o usuário.

Agentes Go recebem política cifrada/assinada e enviam telemetria. A partir da versão 1.4.2 o serviço do agente é instalado blindado (Linux: systemd com capacidades mínimas, ProtectSystem=strict e NoNewPrivileges; Windows: DACL restrita, início atrasado e recuperação por falha). A partir da versão 1.4.1 o agente também executa o **SCA** somente leitura: CIS Nível 1 (52 regras Linux, 16 Windows) e, quando ativados, catálogos SSG (CIS L1/L2 e STIG para Ubuntu 22.04/24.04, Debian 12 e RHEL/Rocky 9), DISA STIG e HardeningKitty (STIG e Microsoft Baseline para Windows), diferenciados por categoria de máquina (desktop, servidor etc.), 1 vez por dia por padrão (opções 1, 2, 3, 4 ou 6 vezes, com intervalos iguais e custo estimado ao administrador). A janela horária preferida vale apenas para a primeira execução; as demais seguem a cadência uniforme (por exemplo, 02:00, 10:00 e 18:00 para 3 execuções/dia). Catálogo versionado com changelog, aprovação e rollback, bundles assinados (HMAC-SHA256), consulta mensal às fontes oficiais, relatório de conformidade com o **CIS Controls v8**, **vulnerabilidades conhecidas (CVE)** via inventário de pacotes e OSV, aprendizado de comportamento, exceções, reconhecimento de falhas e chamados automáticos. O token de pareamento é único e expira; chaves podem ser revogadas/renegociadas. A política define intervalos, limites de CPU/RAM/disco/TCP, itens habilitados, serviços, processos e plugins. SNMP v1/v2c/v3 é coletado localmente pelo agente.

Desde o agente 1.6.x o Windows recebe checagens revisadas: **Windows Antivirus** com Defender, Sophos, Bitdefender, Kaspersky, ESET, CrowdStrike e SentinelOne (sem nenhum produto ativo = CRIT), **Windows Update** sem falsos críticos e **Security Logs** que distingue "sem eventos" de falha de permissão; o serviço grava `agent.log` com rotação e `install-service` pode ser repetido sem erro. Os limiares por item configurados na web seguem a direção correta (≥ para máximo, ≤ para mínimo; célula vazia = sem limiar).

Regras de notificação escolhem clientes/hosts/tags/items, têm IDs de cinco dígitos e agrupam alertas por quantidade, tempo ou ambos. O envio mostra a última notificação e conserva primeira/última ocorrência. Só transições de estado geram novo aviso. Telegram/e-mail, janelas de manutenção e abertura/fechamento de chamados são configuráveis. Os itens do **SCA** e das **vulnerabilidades (CVE)** seguem exatamente as mesmas regras: cada avaliação é processada uma única vez (o agente reenvia o último resultado em toda telemetria), só mudanças reais de estado notificam e cada item entra no agrupamento configurado (imediato, quantidade, janela de tempo ou ambos), sem mensagens repetidas por ciclo.

**Segurança de plugins:** scripts executam no host cliente, sem sandbox, com privilégios do serviço do agente. Confirmação explícita, assinatura, SHA-256 e triagem antimalware são barreiras de controle, não isolamento nem garantia de segurança. Revise o código e use conta com privilégios mínimos.

## Benefícios para empresas de TI e prestadores

- Centraliza contatos, inventário, credenciais e histórico do atendimento por cliente.
- Separa contas administrativas, operadores e visualizadores, inclusive acesso restrito a painéis.
- Organiza a triagem e o trabalho de chamados, evitando duplicidade e associando respostas por email com cautela.
- Permite conferir infraestrutura e disponibilidade sem exigir portas de entrada no cliente para os agentes.
- Acompanha propostas comerciais e aceite pelo link público sem misturar isso com emissão fiscal.
- Mantém controles para operação: sessão/MFA, bloqueio de login, locks de edição, auditoria e backups cifrados.
- Utiliza PostgreSQL e componentes livres, com código-fonte e guias de implantação fornecidos.

## Requisitos e limites importantes

**Servidor:** Python **3.12+**, `venv`, `pip`, PostgreSQL e clientes `pg_dump`/`pg_restore`. **PostgreSQL com TimescaleDB desde o início: etapa essencial de toda instalação nova**, inclusive pequenas. Instale a extensão antes do primeiro acesso ao sistema: o histórico de telemetria nasce como hypertable (chunks de 1 dia para amostras e 7 dias para eventos) e comprimido por coluna (`segmentby machine_id`), e a retenção descarta chunks vencidos sem `DELETE`. Sem a extensão o sistema funciona, mas sem compressão e com mais disco e custo de limpeza; ligá-la depois também funciona, porque o app converte o histórico existente na inicialização (ou com `telemetry_timescale.py --migrate`). A extensão é criada uma vez pelo administrador do PostgreSQL (requer superusuário). Passo a passo completo em `docs/DOCUMENTACAO_COMPLETA.md` §13.1. OpenSSL é exigido no launcher Linux para validar certificado TLS. Produção deve ter TLS, conexão protegida e permissões de arquivos corretas. Dimensionamento testado com agentes reais: até 50 agentes 2 vCPUs/2–4 GB; 50–200 2–4 vCPUs/4–8 GB; 200–400 4 vCPUs/8–12 GB; 400–800 4–8 vCPUs/12–16 GB; 800–2 000+ 8–16 vCPUs/16–32 GB (SSD). Depois de instalar, rode `scripts/install_protection.sh` (direto ou nginx 443 com Let's Encrypt/certificado próprio/autoassinado de 365 dias, ufw ou iptables com regras no boot, fail2ban, sysctl, systemd, logs em `/var/log/synapse-admin`) e `scripts/server_security_audit.py`. Login bloqueado: Configurações → Usuários → Bloqueios ativos, ou `scripts/unlock_login.py`.

**Agentes:** binário compatível com SO/arquitetura, privilégio administrativo para instalação/serviço e relógio sincronizado com diferença máxima de **±5 minutos**. Saída HTTPS da máquina cliente para a API de agentes, sem abrir porta de entrada no cliente. O binário é estático; scripts podem precisar de shell/PowerShell/Python.

Go **1.27.5+** é necessário apenas para recompilar o agente. O Financeiro não emite NFS-e automaticamente, não cobra e não realiza baixa bancária automática. A conciliação é manual e exige valor exato ao centavo. O antigo menu de checks DNS/TCP/TLS/HTTP/SSH foi removido. Não use banco de produção para testes ou restauração de ensaio.

## Instalação rápida — Linux

Siga o [guia do servidor](docs/INSTALACAO_SERVIDOR_E_CONFIGURACAO.md) antes de iniciar em produção.

```bash
sudo apt install python3-venv python3-pip postgresql postgresql-client unzip
sudo -u postgres createuser --login synapse
sudo -u postgres createdb --owner=synapse synapse_admin
# ESSENCIAL: TimescaleDB desde o início (ver docs/DOCUMENTACAO_COMPLETA.md §13.1).
# Repositório oficial (packagecloud) do seu codename; Debian: troque "ubuntu" por "debian".
DISTRO_CODENAME="$(lsb_release -c -s)"
echo "deb https://packagecloud.io/timescale/timescaledb/ubuntu/ ${DISTRO_CODENAME} main" | sudo tee /etc/apt/sources.list.d/timescaledb.list
wget --quiet -O - https://packagecloud.io/timescale/timescaledb/gpgkey | sudo gpg --dearmor -o /etc/apt/trusted.gpg.d/timescaledb.gpg
sudo apt update
PG_MAJOR="$(sudo -u postgres psql -Atqc 'SHOW server_version' | cut -d. -f1)"
sudo apt install "timescaledb-2-postgresql-${PG_MAJOR}" "postgresql-client-${PG_MAJOR}"
# Acrescente timescaledb ao shared_preload_libraries preservando outras bibliotecas, depois:
sudo systemctl restart postgresql
sudo -u postgres psql -d synapse_admin -c "CREATE EXTENSION IF NOT EXISTS timescaledb;"
sudo mkdir -p /opt/Synapse
sudo chown -R "$USER":"$USER" /opt/Synapse
cd /opt/Synapse
# Extraia/copie esta distribuição ou clone o repositório neste diretório.
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
chmod 600 .env
# Gere APP_ENCRYPTION_KEY e configure DATABASE_URL, admin inicial e gateway HTTPS.
.venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
chmod +x run_https.sh
./run_https.sh
```

Use `DATABASE_URL="host=/var/run/postgresql dbname=synapse_admin"` com autenticação peer adequada, ou credenciais/TCP conforme a instalação. Defina chave Fernet, usuário/nome/senha do primeiro admin e `SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN`/`SESSION_COOKIE_GATEWAY_URL` para HTTPS. A senha inicial exige no mínimo **12 caracteres**.

Na primeira inicialização sem certificado, acesse pelo loopback/túnel SSH, cadastre MFA e configure o certificado. Em **Configurações → Certificados HTTPS**, instale o par correto e reinicie. Para agentes de outras máquinas/VPN, configure `SYNAPSE_AGENT_API_ENABLED=1`, `SYNAPSE_AGENT_API_BIND=0.0.0.0`, `SYNAPSE_AGENT_API_TLS=1` e libere **8766/tcp** no firewall do servidor.

Instalação do agente, plataformas e resolução de problemas: [INSTALACAO_AGENTES.md](docs/INSTALACAO_AGENTES.md). O agente Linux usa serviço **SynapseAgent.service** e configuração em `/etc/synapse-agent/config.json`; o token não deve ser reutilizado.

## Documentação

- [Manual de uso completo](docs/MANUAL_DE_USO.md): menus, submódulos, campos, permissões e passo a passo.
- [Documentação técnica completa](docs/DOCUMENTACAO_COMPLETA.md): arquitetura, esquemas, implantação, segurança, permissões, agentes, logs, backup e limites.
- [Servidor e configuração](docs/INSTALACAO_SERVIDOR_E_CONFIGURACAO.md)
- [Instalação dos agentes](docs/INSTALACAO_AGENTES.md) (comandos e flags: seção "Comandos do agente" do manual)
- [Agente offline no painel: diagnóstico](docs/AGENTE_OFFLINE_E_DIAGNOSTICO.md)
- [Política pendente no agente](docs/CHECK_POLICY_PENDING.md)
- [Regras de classificação automática de chamados por e-mail](docs/REGRAS_CLASSIFICACAO_CHAMADOS.md)
- [Segurança do servidor contra ataques web, DDoS, invasão, roubo de dados e fileless, com teste de carga e hardware](docs/SEGURANCA_SERVIDOR_ANTIATAQUES.md)
- [Segurança e triagem de scripts](docs/SEGURANCA_TRIAGEM_SCRIPTS.md)
- [Avaliação de Segurança (SCA · CIS, SSG, STIG, HardeningKitty e CVE)](docs/AVALIACAO_SEGURANCA_SCA.md): perfis e categorias de máquina, catálogo versionado e assinado, atualizações mensais, CIS Controls v8, vulnerabilidades, frequência com custo e dependências por sistema operacional

## Testes e auditoria da interface

```bash
pip install -r requirements.txt
pytest tests -q                    # suíte automatizada
# Auditoria dinâmica (AppTest): percorre menus, abas e seletores e reporta exceções e avisos do Streamlit
DATABASE_URL="host=127.0.0.1 dbname=seu_banco user=... password=..." \
ADMIN_PASSWORD="..." APP_ENCRYPTION_KEY="..." python tools/ui_smoke_audit.py
```

A auditoria entra com o usuário `admin` existente no banco informado e apenas abre menus e troca abas; ela não clica em botões de salvar, enviar ou excluir. Ainda assim, prefira um banco de homologação.

## Estrutura do repositório

```text
.
├── app.py                     # Interface, menus, autenticação, módulos e workers
├── monitoring_*.py            # Dashboards, telemetria, notificações, políticas e ponte de chamados
├── client_dashboard*.py       # Visão Geral de Clientes e componentes de painéis
├── ticket_*.py                # Fila, email/IMAP, anexos, histórico, SLA e retenção
├── crm.py, proposals.py       # CRM, propostas, modelos e aceite público
├── finance_integrations.py    # OFX, SMTP/assinaturas e regras financeiras auxiliares
├── activity_reporting.py      # Ordenação cronológica das atividades dos clientes
├── report_layout.py           # Larguras de coluna por conteúdo nas tabelas dos relatórios
├── telemetry.py               # Chaves, ingestão, histórico e avaliação dos agentes
├── agent_*.py                 # API, downloads e releases dos agentes
├── plugin_security.py         # Proteção dos caminhos físicos dos plugins
├── *mfa.py, login_security.py # TOTP, bloqueio e autenticação
├── session_*.py               # Gateway de cookies e diagnósticos privados
├── *backup*.py, record_locks.py, client_scope.py
├── synapse-agent/             # Código-fonte Go, instaladores, scripts e dist/ dos binários
├── docs/                      # Manuais, implantação, configuração e segurança
├── systemd/                   # Unidades de serviço do painel e worker de backup
├── tests/                     # Testes automatizados
├── tools/                     # Auditoria dinâmica da interface (ui_smoke_audit.py)
├── run_https.sh               # Launcher Linux com supervisão dos serviços
├── .env.example               # Modelo de configuração sem credenciais reais
├── requirements.txt           # Dependências da aplicação
├── requirements.lock          # Versões fixadas das dependências
└── LICENSE, THIRD_PARTY_*     # Licença principal, avisos e documentos de terceiros
```

Os módulos `.py` na raiz fornecem tanto interface quanto regras e serviços de apoio. O site institucional estático (GitHub Pages, https://fonsecavagner.github.io/) fica no repositório separado `fonsecavagner/fonsecavagner.github.io` e não faz parte deste projeto. O `dist/` dentro do agente é separado da distribuição do servidor e contém os binários oficiais publicados.

## Licença

GNU **AGPL-3.0**. Consulte o [texto integral da licença](LICENSE) e os avisos de terceiros em [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Disponibilizar uma versão modificada para interação remota em rede exige cumprir as obrigações da licença, inclusive disponibilizar o código-fonte correspondente.
