# Remediações da auditoria de segurança e estabilidade — 20/12/2026

> **Registro histórico (não é guia vigente).** Consulte **INSTALACAO_AGENTES.md** para instalação e **AVALIACAO_SEGURANCA_SCA.md** para a avaliação atual de SSH.
> O build 1.0.5 é histórico; o manifesto publicado corresponde ao agente 1.6.7. A pendência SSH foi resolvida na 1.6.0: `Include` é expandido e `Match` não substitui o valor global; o diretório de plugins é protegido e arquivos retirados são removidos.

## Escopo e limites

Este incremento aplica correções nos achados técnicos reproduzíveis ou confirmáveis no checkout. Nenhuma conexão foi feita a PostgreSQL de produção, nenhum host de cliente foi acessado e nenhuma migração de banco foi executada. O checkout não contém `.git`; por isso não foi possível comparar alterações com um estado-base versionado. A auditoria original declara que partes são inferidas e que diversos módulos não foram revisados; este documento não representa uma auditoria integral nem certificação de segurança.

## Correções implementadas

- Checks SMART, DB2, SAP HANA e TSM: tratam códigos de saída e falhas explicitamente, evitam estados OK falsos, corrigem temperatura SMART e saída duplicada de `pgrep`; há harness com executáveis simulados.
- Inicialização e credenciais: o DSN deixou de ser argumento do processo do gateway de sessão; falhas ao cifrar credenciais SNMP interrompem a gravação, sem persistir plaintext.
- Spool de telemetria: limite de 256 MiB/10.000 registros, erro de backpressure sem sobrescrever dados, lotes limitados e quarentena de registros inválidos; o formato AES-GCM foi preservado. Não há lock interprocessos para múltiplos agentes simultâneos usando o mesmo spool.
- Gateway e API do agente: timeouts e concorrência limitada; resposta 503 quando saturados ou indisponíveis; corpo HTTP com prazo total, limitador com shards LRU e uso de `X-Forwarded-For` apenas para proxies configurados em `SYNAPSE_AGENT_TRUSTED_PROXIES`.
- Agente: assinatura Ed25519 obrigatória para respostas de ingestão, suporte de proxy via `HTTPS_PROXY`/`NO_PROXY`, limite de intervalo de coleta (15–3600 s), melhorias de timeout/cache/concorrência do runner e bloqueio SSRF para CGNAT `100.64.0.0/10`.
- Instalação: token sem eco em TTY e enviado pelo fluxo interativo/stdin, rollback em falha de upgrade e opção de CA no instalador macOS.
- Configuração do servidor: `.env` só é carregado se for arquivo regular não symlink, de propriedade do UID efetivo e sem escrita para grupo/outros; cache de releases com TTL/invalidação.
- Checks do sistema: valor histórico de 20/12. No agente atual, `Include` é expandido em ordem e blocos `Match` não substituem o valor global; first-obtained-value/defaults de OpenSSH são respeitados. Firewall sem regras gera WARN e backend não consultável gera UNKNOWN.
- Erros de checks são mais úteis sem incluir URLs, credenciais ou corpos de resposta; consultas dinâmicas auditadas foram limitadas a parâmetros e allowlists onde a origem era confirmável.
- Fullscreen: o host agora é limitado pelas quatro bordas da janela visível (topo após os controles, laterais ancoradas e base 44 px acima do limite); removemos dimensões 100vw/100dvh que podiam divergir da área efetiva. O canvas é centralizado nas proporções 16:9, 16:10 e 21:9; Full preenche somente esse host limitado.
- Distribuição: binários do agente recompilados para os nove alvos documentados e manifesto SHA-256 regenerado.

## Validação executada

- Suíte Python antes do ajuste final: `python3 -m pytest -q` — 220 passaram, 1 ignorado e 30 subtestes passaram, incluindo regressões fullscreen para vários viewports e proporções.
- Go: `go test ./...`, `go vet ./...` e `go test -race ./...` — passaram.
- `scripts/quality_checks.sh` — passou nos checks disponíveis; `ruff` e `shellcheck` foram pulados porque não estão instalados no ambiente.
- Scripts shell: `bash -n` em todos os `.sh` do projeto, mais o harness de regressão dos checks embutidos — passou.
- Sintaxe Python: `py_compile` para gateway e API — passou.
- Build multiplataforma: `make build-all` — gerou 9 binários e `release-manifest.json` para agente versão 1.0.5. Resultado histórico do build de 20/12; consulte o manifesto da versão 1.6.7 publicada com esta distribuição.
- Não houve validação visual em navegador conectado; as correções foram validadas por testes de geometria/viewport e sintaxe, não por captura/renderização real. A validação visual final deve ser feita no ambiente do usuário.

## Itens pendentes / escopo não confirmado

- O diretório gerenciado é restrito, recusando links simbólicos e arquivos inseguros, e arquivos desatribuídos/revogados são removidos na próxima política; consulte o coletor atual em `synapse-agent/internal/collector/plugins.go`. A proteção e a poda dos plugins locais já estão implementadas.
- Não foi feita limpeza em massa dos avisos Ruff (`except: pass`, imports) porque a ferramenta e os locais detalhados dos achados não estavam disponíveis. Não foram instaladas dependências por rede.
- O revisor de SQL concluiu que os pontos rastreados estavam sujeitos a parâmetros/allowlists internas, exceto a interpolação de `activity_label`, que foi parametrizada. A revisão ficou limitada aos locais enumerados na auditoria; não foi confirmada injeção nos demais.
- Esta pendência histórica foi resolvida no agente 1.6.0: consulte o tratamento atual de `Include` e `Match` em **AVALIACAO_SEGURANCA_SCA.md**.
- O limitador de API usa o endereço do peer se nenhum proxy confiável for configurado; se houver proxy reverso, configure os CIDRs corretos em `SYNAPSE_AGENT_TRUSTED_PROXIES`.
- A auditoria de origem lista outros módulos não revisados (incluindo MFA, licensing, backups/integrações financeiras e scripts PowerShell/VBS/BAT); permanecem fora do escopo deste incremento.
