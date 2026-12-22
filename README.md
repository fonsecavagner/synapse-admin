> **Backend:** PostgreSQL-only.

# Synapse Admin

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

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

## Sobre

Synapse Admin é uma aplicação em Python/Streamlit para gestão de clientes, máquinas, acessos, chamados, monitoramento, CRM, propostas, financeiro e relatórios. O banco implementado é PostgreSQL. Agentes Go opcionais enviam telemetria ao servidor; dispositivos SNMP são consultados por um agente coletor.

Esta distribuição é preparada para instalação nova. O bootstrap cria os schemas `app` e `telemetry` no PostgreSQL. Não inclui conversão de bancos legados. Não use banco de produção para testes.

## Documentação

- [Documentação completa: arquitetura, módulos, segurança e configurações](docs/DOCUMENTACAO_COMPLETA.md)
- [Instalação do servidor e configuração](docs/INSTALACAO_SERVIDOR_E_CONFIGURACAO.md)
- [Instalação dos agentes](docs/INSTALACAO_AGENTES.md)
- [Manual de uso](docs/MANUAL_DE_USO.md)
- [Resolver `check_policy_pending`](docs/CHECK_POLICY_PENDING.md)
- [Triagem de segurança de scripts](docs/SEGURANCA_TRIAGEM_SCRIPTS.md)
- [Teste SNMP e chamados automáticos](docs/TESTE_SNMP_E_CHAMADOS_AUTOMATICOS.md)
- [Autoria e créditos](AUTHORS.md)

## Requisitos

Consulte o guia de instalação para versões e dependências da distribuição. São necessários Python, PostgreSQL e, para monitoramento distribuído, os binários apropriados do agente. Configure TLS antes de permitir acesso pela rede.

## Segurança operacional

Não versione `.env`, chaves, certificados privados, backups, logs ou dados reais de clientes. Proteja `APP_ENCRYPTION_KEY` separadamente do banco. Plugins atribuídos aos agentes executam localmente com os privilégios da conta do serviço e não contam com sandbox; revise os scripts e aplique privilégio mínimo.

Chamados aceitam anexos armazenados em diretório próprio, fora do banco. NFS-e é fluxo manual de rascunho e acompanhamento; pagamentos bancários não são enviados automaticamente.

## Repositório e site

Código-fonte: [github.com/fonsecavagner/synapse-admin](https://github.com/fonsecavagner/synapse-admin). O site informativo aponta para este repositório e para os documentos versionados em `docs/`.

## Licença

GNU AGPL-3.0. Consulte o arquivo [`LICENSE`](LICENSE) integral.
