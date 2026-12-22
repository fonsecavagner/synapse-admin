# Avisos de software de terceiros

O Synapse Admin e o Synapse Agent são distribuídos sob a GNU Affero General Public License, versão 3 (GNU AGPL-3.0). O texto integral está em [`LICENSE`](LICENSE). O projeto declara copyright © 2026 Vagner Fonseca — Synapse Admin, conforme o `README.md`.

## Resultado da inspeção do código incluído

Na inspeção do repositório em 15 de dezembro de 2026, não foram encontrados cabeçalhos de copyright, avisos de licença proprietária ou arquivos de licença proprietária nos fontes próprios do servidor, do agente ou dos checks embutidos. Os nomes de produtos como Microsoft, Oracle e Veeam aparecem como alvos consultados pelos checks, não como código desses produtos. Essa varredura de arquivos e metadados não autentica a autoria histórica de cada linha; os titulares do projeto devem conservar a procedência e as autorizações de contribuições externas.

O repositório e os pacotes de fonte não incluem código de plugins de terceiros. A interface distribui modelos Synapse originais e scripts próprios aprovados pelo administrador; cabe ao responsável conservar a procedência e verificar a licença de qualquer código que inclua manualmente.

## Bibliotecas vinculadas aos binários do agente Go

A lista abaixo foi comparada com os metadados `go version -m` dos binários presentes em `synapse-agent/dist/`. Os textos integrais das licenças e avisos dos módulos estão em [`THIRD_PARTY_LICENSES/`](THIRD_PARTY_LICENSES/).

| Módulo | Versão | Licença declarada pelo upstream | Copyright/atribuição |
|---|---:|---|---|
| `github.com/ebitengine/purego` | `v0.11.3` | Apache-2.0 | Ebitengine Authors |
| `github.com/go-ole/go-ole` | `v1.2.6` | MIT | Yasuhiro Matsumoto, 2013–2017 |
| `github.com/gosnmp/gosnmp` | `v1.47.0` | BSD-3-Clause | The GoSNMP Authors, 2012–2020 |
| `github.com/kardianos/service` | `v1.3.0` | Zlib | Daniel Theophanes, 2015 |
| `github.com/shirou/gopsutil/v4` | `v4.26.11` | BSD-3-Clause | WAKAYAMA Shirou, 2014 |
| `github.com/tklauser/go-sysconf` | `v0.4.0` | BSD-3-Clause | Tobias Klauser, 2018–2022 |
| `github.com/tklauser/numcpus` | `v0.12.0` | Apache-2.0 | Tobias Klauser |
| `github.com/yusufpapurcu/wmi` | `v1.2.4` | MIT | Stack Exchange, 2013 |
| `golang.org/x/crypto` | `v0.62.0` | BSD-3-Clause | The Go Authors, 2009 |
| `golang.org/x/sys` | `v0.51.0` | BSD-3-Clause | The Go Authors, 2009 |

Os binários também contêm a biblioteca padrão Go, sob BSD-3-Clause; seu texto e aviso estão em [`THIRD_PARTY_LICENSES/go_standard_library_LICENSE.txt`](THIRD_PARTY_LICENSES/go_standard_library_LICENSE.txt). O `go.mod` lista módulos transitivos adicionais necessários apenas a outras combinações/plataformas ou testes; eles não aparecem como dependências vinculadas nos binários auditados. As licenças desses módulos continuam indicadas nas respectivas origens upstream e devem ser verificadas se a matriz de builds mudar.

As bibliotecas listadas usam licenças permissivas compatíveis com a redistribuição junto a software AGPL-3.0, desde que seus avisos e condições sejam preservados. Os arquivos de licença copiados para `THIRD_PARTY_LICENSES/` são os textos disponibilizados pelos próprios projetos upstream.

## Dependências Python declaradas

O repositório contém as faixas de versão em `requirements.txt` e um lock reproduzível com hashes em `requirements.lock`; não distribui os pacotes Python instalados. As licenças upstream das dependências diretas declaradas são permissivas:

| Pacote | Versão em `requirements.lock` | Licença upstream indicada |
|---|---|---|
| `streamlit` | `1.68.0` | Apache-2.0 |
| `cryptography` | `50.0.2` | Apache-2.0 OR BSD-3-Clause |
| `pandas` | `2.3.3` | BSD-3-Clause |
| `python-dotenv` | `1.2.4` | BSD-3-Clause |
| `reportlab` | `4.5.1` | BSD-3-Clause |
| `Pillow` | `13.0.0` | MIT-CMU |
| `streamlit-cookies-controller` | `0.0.4` | MIT |
| `qrcode` | `8.3.1` | BSD-3-Clause |
| `plotly` | `6.9.0` | MIT |

Os textos upstream das licenças dessas dependências estão em [`THIRD_PARTY_LICENSES/python/`](THIRD_PARTY_LICENSES/python/) e os nomes dos arquivos registram as versões fixadas no lock. Para instalação reproduzível, use `requirements.lock`; quem instalar somente por `requirements.txt` pode resolver versões diferentes e deve conferir os avisos correspondentes. As dependências transitivas também estão fixadas no lock. Distribuições binárias ou espelhos privados devem conservar os avisos exigidos por cada pacote; reavalie a árvore de dependências quando atualizar os arquivos de requisitos.
