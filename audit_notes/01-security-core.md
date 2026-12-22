# Auditoria de segurança — núcleo Synapse

**Escopo:** segurança, identidade, sessões, permissões, dados e PostgreSQL/backup. Inspeção estática do checkout `/tmp/controle`, sem conexão a banco e sem alterações de código. Auditoria limitada aos arquivos listados e respectivos pontos correlatos. A análise não certifica a implantação em produção.

## Resumo executivo

Não identifiquei, nos trechos examinados, um bypass direto de autenticação ou autorização que justifique P0/P1. Há bons controles de MFA obrigatório por padrão, senhas com PBKDF2, tokens aleatórios armazenados como hash, cookies HttpOnly, limitação de tentativas, escopo por cliente e backup criptografado. Há, contudo, riscos de segurança e operação: as contas administrativas podem ser excluídas do MFA por exceção; sessões especiais de visualização não expiram por inatividade e podem manter credencial por um ano; o backup cobre schemas mas deliberadamente não guarda ownership/ACL nem roles globais; e a política de controle de tentativas não foi comprovada contra spraying distribuído nem alterações simultâneas concorrentes. A implantação real do TLS, o proxy, o privilégio efetivo do usuário PostgreSQL e a restauração não foram verificados.

## Achados

### A-01 — Exceção administrativa ao MFA sem salvaguarda visível no fluxo de autenticação

**Prioridade: P2.** `app.py:3079-3086` considera MFA obrigatório salvo quando `mfa_exempt` está marcado. O comentário define a exceção para administradores, mas os trechos do login não mostram exigência de reautenticação, aprovação dupla, justificativa auditada ou prazo de expiração para concedê-la. A exceção permite que uma conta admin passe somente por senha (`app.py:3294-3304`). Se um administrador alterar esse atributo ou se a conta for configurada indevidamente, o acesso privilegiado perde o segundo fator. A busca no ponto de administração de usuários não confirmou todos os caminhos de alteração de `mfa_exempt`; logo, a lacuna é sobre o mecanismo de governança observável, não alegação de que qualquer usuário possa defini-lo.

**Mitigação:** remover a exceção para contas administrativas; se indispensável, exigir reautenticação forte, justificativa, auditoria imutável, aprovação independente e exceção temporária com alerta. Adicionar teste de política para todas as rotas de login/alteração.

### A-02 — Sessão persistente de visualizador pode manter acesso por até um ano sem expiração ociosa

**Prioridade: P2.** `app.py:3111-3113` emite cookie de longa duração para usuário com `dashboard_viewer` e `dashboard_viewer_no_idle_expiration`; `app.py:3146-3150` restaura a sessão sem limite ocioso nessa condição. `session_cookie_gateway.py:21,55-64,92-95` configura idade de cookie de 365 dias e não rejeita sessão por idade ociosa quando essa opção está ativa. O cookie é HttpOnly/SameSite e, em produção corretamente configurada, Secure, mas seu furto, dispositivo compartilhado ou estação esquecida pode preservar acesso prolongado. O comentário não documenta compensações como restrição de dados, autenticação recente ou prazo máximo absoluto.

**Mitigação:** evitar sessão sem expiração; preferir idle timeout curto e prazo absoluto renovado só após reautenticação. Se a necessidade operacional prevalecer, aplicar conta de privilégio mínimo e dados estritamente de leitura, limitar origem/dispositivo e revisar concessões periodicamente.

### A-03 — Arquivo de backup não inclui objetos globais PostgreSQL nem ACL/ownership

**Prioridade: P2.** `postgres_backup.py:85-95` chama `pg_dump` apenas para schemas `app` e `telemetry`, com `--no-owner --no-privileges`; restauração usa as mesmas exclusões em `postgres_backup.py:129-134`. Isso é coerente para portabilidade de schemas, mas não recria roles globais, memberships, tablespaces ou grants necessários à aplicação. A documentação oficial de `pg_dump` informa que ele exporta um banco individual e remete ao `pg_dumpall` para objetos globais, como roles e tablespaces. Uma recuperação em ambiente novo pode deixar o Synapse sem roles/permissões esperadas ou requerer recriação manual; esse risco afeta disponibilidade e pode induzir concessões amplas improvisadas.

**Mitigação:** documentar e automatizar backup seguro de roles/memberships (sem expor hashes de senha em logs), manter manifesto versionado de grants mínimos e testar recuperação completa em cluster isolado. Não assumir que o backup de aplicação é recuperação integral do cluster.

### A-04 — Limites do login podem ser contornados em ataques distribuídos e não há gestão concorrente comprovada

**Prioridade: P2.** `app.py:2284-2300` cria chaves HMAC por IP e conta. `app.py:2314-2337` bloqueia após dez falhas na janela de 15 minutos, até 15 minutos, e poda linhas acima de 10.000. O limite associado à conta ajuda contra brute force, mas chaves de conta ausentes para username vazio e a disponibilidade do IP dependente de `st.context.ip_address` (`app.py:2286-2290`; autoauditoria reconhece fallback sem IP em `app.py:2813-2816`) deixam caminhos degradados. Um atacante distribuído pode pulverizar tentativas por contas, e o código lê/atualiza contadores em transações separadas sem bloqueio explícito; não foi demonstrada atomicidade sob tentativas paralelas. O endpoint de verificação MFA usa as mesmas chaves em `app.py:3194-3198,3246-3249`.

**Mitigação:** garantir limite confiável na borda (proxy/WAF) e limite por conta/IP com transação atômica ou operação SQL atômica; definir tratamento de IP somente a partir de proxy confiável. Alertar sobre anomalias de password spraying, sem depender de lockout permanente que permita negação de serviço.

### A-05 — Conexão cria schema e define `search_path` em todas as conexões

**Prioridade: P3 (condicional ao modelo de privilégios).** `database.py:45-64` executa `CREATE SCHEMA IF NOT EXISTS` e `SET search_path TO "{schema}", public`, com interpolação de `schema` entre aspas. Nos usos observados os schemas são constantes (`app` ou `telemetry`); não há indicação de entrada de usuário nesse parâmetro. Ainda assim, o caminho requer privilégios DDL do papel de runtime para criar schema quando ausente. Caso a aplicação use um papel amplo, uma exploração de falha na aplicação ganha impacto maior; incluir `public` no caminho também merece revisão dos privilégios de criação e objetos resolvidos nesse schema.

**Mitigação:** provisionar schemas/migrações por papel de implantação separado, revogar CREATE desnecessário do papel de runtime, qualificar tabelas e restringir `search_path`/permissões de `public`. Validar papel efetivo via configuração e catálogos em ambiente autorizado; não foi acessado banco nesta auditoria.

## Pontos fortes confirmados no código

- **Hash de senha:** sal aleatório de 16 bytes e PBKDF2-HMAC-SHA256 com 600.000 iterações; comparação por `hmac.compare_digest` (`app.py:2107-2121`).
- **Sessões:** token `secrets.token_urlsafe(48)`, persistência somente do SHA-256 e sessão server-side (`app.py:3095-3099`; `app.py:2436`); validação confere usuário ativo e idle timeout no gateway (`session_cookie_gateway.py:67-96`).
- **Cookie e gateway:** cookie `HttpOnly`, `SameSite=Strict`, `Secure` quando TLS habilitado, `Path=/` (`session_cookie_gateway.py:28-43`); CORS exige origem exata, corpo limitado, sem logs HTTP padrão com dados (`session_cookie_gateway.py:179-237,254-391`). Sem TLS, gateway permite bind apenas em loopback (`session_cookie_gateway.py:442-461`).
- **MFA:** TOTP com segredo aleatório de 160 bits, comparação constante, contador monotônico de uso e códigos de recuperação de uso único armazenados como digest (`mfa.py:18-49,57-84`; MFA persistida cifrada em `app.py:3236-3262`). MFA é obrigatória por padrão (`app.py:3079-3086`).
- **Permissões por cliente:** acesso restrito deriva os IDs do banco, usuário inativo recebe conjunto vazio, filtro SQL é parametrizado e escopo é atualizado dentro de transação (`client_scope.py:73-88,91-127,130-172`). Administradores e contas sem restrição são explicitamente irrestritos; isso é uma decisão de política a validar, não falha demonstrada.
- **Backup:** arquivo custom-format autenticado com AES-GCM, derivação PBKDF2-SHA256, diretórios/arquivos temporários com permissões privadas, validação do arquivo e restauração com `--single-transaction`; cria dump de segurança antes de restaurar (`backup_streaming.py:31-65,68-110`; `postgres_backup.py:85-96,129-159`). Argumentos removem senha do DSN e mensagens tentam ocultá-la (`postgres_backup.py:55-81`).
- **Auditoria de sessão:** logging usa campos permitidos, evita tokens e aplica modo 0600 e retenção (`session_logging.py:43-64,78-91,172-212`).
- **Implantação:** serviço systemd executa como usuário dedicado, `UMask=0077` (`systemd/synapse-admin.service:6-18`); launcher local sem TLS limita o Streamlit/gateway a loopback e HTTPS habilita proteções XSRF/CORS (`run_https.sh:269-294`). Isto é configuração de launcher, não confirmação do estado do serviço real.

## Gaps e limites da evidência

- Nenhum banco real foi consultado. Não validei papéis/grants, usuários existentes, contagem/admins, `mfa_exempt`, valores de timeouts, índices, políticas RLS, constraints ou dados de produção.
- Não iniciei a aplicação, gateway, testes ou backup/restore; testes vistos foram apenas inspecionados como código. Não realizei pentest dinâmico, fuzzing, análise de dependências ou validação de headers na rede.
- A exposição real de TLS, proxy reverso, firewall, trust de `X-Forwarded-For`, `SESSION_COOKIE_SECURE`, segredo `APP_ENCRYPTION_KEY`, destino/permissões de backups e acesso a logs não foi verificada. A própria autoauditoria registra limite de verificação de transporte (`app.py:2808`).
- O módulo `client_scope.py` demonstra helper de escopo, mas não foi feita revisão exaustiva de cada consulta/rota de todas as áreas. O escopo de monitoramento, chamados e CRM/financeiro foi deliberadamente excluído em profundidade conforme pedido.
- Não há inventário de requisitos ASVS nem correspondência requisito-a-requisito. As referências são critérios de comparação e não declaração de conformidade.
- Não foi verificada independência da chave de backup em relação ao servidor nem execução periódica bem-sucedida ou teste de desastre. `backup_worker.py:73-84` deriva senha via HMAC da chave da aplicação quando não há chave dedicada; comprometimento dessa chave afeta também confidencialidade de cópias legadas/automáticas.

## Fontes oficiais verificadas

1. **OWASP Session Management Cheat Sheet** — página oficial da OWASP Cheat Sheet Series; data de publicação não indicada na página consultada. Verificada em 20 dez. 2026. URL: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html. Orienta token de sessão aleatório e imprevisível, proteção do transporte, cookies e validade de sessão. Usada para cotejar token, cookies e sessões longevas.
2. **OWASP Authentication Cheat Sheet** — página oficial da OWASP Cheat Sheet Series; data de publicação não indicada na página consultada. Verificada em 20 dez. 2026. URL: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html. Recomenda MFA e throttling contra tentativas; ressalta equilíbrio entre bloqueio e negação de serviço. Usada para avaliar MFA e rate limit.
3. **OWASP Application Security Verification Standard (ASVS) 5.0.0** — publicação estável em 30 maio 2025, conforme página oficial. URL: https://owasp.org/www-project-application-security-verification-standard/. O ASVS estabelece base de requisitos técnicos verificáveis para aplicações e serviços web; citado como estrutura de comparação, não como auditoria de conformidade.
4. **PostgreSQL 19 Documentation — `pg_dump`** — documentação oficial atual, PostgreSQL 19. URL: https://www.postgresql.org/docs/current/app-pgdump.html. Explica que `pg_dump` cobre um banco, enquanto objetos globais (incluindo roles e tablespaces) requerem `pg_dumpall`; informa também que restauração executa código fornecido por superusuários da origem. Usada para avaliar escopo e recuperação do backup.
5. **NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management** — publicação de 2025; a página consultada indica atualização em 26 ago. 2025. URL: https://pages.nist.gov/800-63-4/sp800-63b.html. Define requisitos de autenticadores e sessões por níveis AAL e recomenda opção resistente a phishing para AAL2. Usada como referência complementar; o produto não foi declarado sistema sujeito ao NIST.
