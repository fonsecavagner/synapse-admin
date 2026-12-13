# Avisos de Software de Terceiros (Third-Party Notices)

O **Synapse Admin** e o **Synapse Agent** são licenciados sob a **GNU Affero General Public License v3.0 (GNU AGPL-3.0)** ([LICENSE](LICENSE)).

Todo o código-fonte do servidor, do agente Go (`synapse-agent/`), dos 77 checks padrão embarcados (`synapse-agent/internal/collector/builtin_checks/`) e dos modelos prontos de plugins (`BUILTIN_SYNAPSE_PLUGIN_TEMPLATES` em `telemetry.py`) é original deste projeto e não incorpora código proprietário nem arquivos copiados de outros projetos de monitoramento. Os perfis básicos de SNMP (`BUILTIN_MIB_TEMPLATES`) contêm apenas identificadores numéricos públicos (OIDs) de protocolo SNMP, sem redistribuir arquivos MIB proprietários de fabricantes.

Este arquivo reúne os avisos de copyright e licenças das bibliotecas de código aberto utilizadas pelo agente Go (incluídas nos binários estáticos em `synapse-agent/dist/`) e pelo servidor Python, em cumprimento às cláusulas de atribuição das licenças BSD, MIT, Apache-2.0 e zlib. Todas as dependências abaixo são compatíveis com a **GNU AGPL-3.0**.

---

## 1. Dependências do Synapse Agent (Go — `synapse-agent/go.mod`)

### Dependências diretas

| Pacote | Versão | Licença | Aviso de Copyright |
|---|---|---|---|
| `github.com/gosnmp/gosnmp` | `v1.47.0` | BSD-3-Clause | Copyright 2012-2020 The GoSNMP Authors |
| `github.com/kardianos/service` | `v1.3.0` | Zlib | Copyright (c) 2015 Daniel Theophanes |
| `github.com/shirou/gopsutil/v4` | `v4.26.11` | BSD-3-Clause | Copyright (c) 2014 WAKAYAMA Shirou |

### Dependências indiretas (transitivas)

| Pacote | Versão | Licença | Aviso de Copyright |
|---|---|---|---|
| `github.com/ebitengine/purego` | `v0.11.3` | Apache-2.0 | Copyright Ebitengine Authors |
| `github.com/go-ole/go-ole` | `v1.2.6` | MIT | Copyright (c) 2013-2017 Yasuhiro Matsumoto |
| `github.com/lufia/plan9stats` | `v0.0.0-20211012122336-39d0f177ccd0` | BSD-3-Clause | Copyright (c) 2019 KADOTA Kyohei |
| `github.com/power-devops/perfstat` | `v0.0.0-20260916203055-22a1a467d9f0` | MIT | Copyright (c) 2020 Power DevOps |
| `github.com/tklauser/go-sysconf` | `v0.4.0` | BSD-3-Clause | Copyright (c) 2018-2022 Tobias Klauser |
| `github.com/tklauser/numcpus` | `v0.12.0` | Apache-2.0 | Copyright Tobias Klauser |
| `github.com/yusufpapurcu/wmi` | `v1.2.4` | MIT | Copyright (c) 2013 Stack Exchange |
| `golang.org/x/sys` | `v0.50.0` | BSD-3-Clause | Copyright (c) 2009 The Go Authors |

### Biblioteca padrão Go

Os binários em `synapse-agent/dist/` também vinculam a biblioteca padrão da linguagem **Go**, distribuída sob licença **BSD-3-Clause** (Copyright (c) 2009 The Go Authors).

---

## 2. Dependências do Servidor Synapse Admin (Python — `requirements.txt`)

| Pacote | Licença |
|---|---|
| `streamlit` | Apache-2.0 |
| `cryptography` | Apache-2.0 OR BSD-3-Clause |
| `pandas` | BSD-3-Clause |
| `python-dotenv` | BSD-3-Clause |
| `reportlab` | BSD-3-Clause |
| `Pillow` | MIT-CMU |
| `streamlit-cookies-controller` | MIT |
| `qrcode` | BSD-3-Clause |
| `plotly` | MIT |

---

## 3. Plugins externos importados pelo usuário (`.mkp`)

O Synapse Admin **não inclui** nenhum pacote `.mkp` de terceiros no repositório nem no pacote distributivo. A função experimental de importação de `.mkp` (`exchange.checkmk.com`) apenas lê arquivos enviados voluntariamente pelo administrador do ambiente. Cabe ao administrador verificar e respeitar a licença de cada plugin de terceiro antes de importá-lo ou executá-lo em sua infraestrutura.
