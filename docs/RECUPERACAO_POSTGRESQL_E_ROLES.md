# Recuperação PostgreSQL e roles

Este guia complementa a [instalação do servidor e configuração](INSTALACAO_SERVIDOR_E_CONFIGURACAO.md), a [visão geral do projeto e do backup](../README.md) e a implementação de backup em [`postgres_backup.py`](../postgres_backup.py). Seu objetivo é tratar separadamente o backup lógico dos schemas Synapse e os objetos globais do PostgreSQL (roles), que não fazem parte desse backup.

> **Escopo e segurança:** o backup PostgreSQL do aplicativo cobre os schemas `app` e `telemetry`. Ele não é um backup completo do cluster e não contém roles globais, ownership ou ACL/permissões. Este documento não declara nomes ou configuração de roles existentes em produção. Use placeholders e obtenha os valores somente por inventário autorizado do ambiente que será recuperado.

## O que o backup do aplicativo inclui e exclui

A implementação em `postgres_backup.py` cria um arquivo custom format por `pg_dump`, selecionando explicitamente `--schema=app` e `--schema=telemetry`. A validação do arquivo exige ambos os schemas e um conjunto mínimo de tabelas Synapse. O dump é feito com `--no-owner` e `--no-privileges`; portanto, não preserva ownership nem ACL/grants. Roles são objetos globais do cluster e não são exportadas por esse dump seletivo. A restauração também usa `--no-owner` e `--no-privileges`, não recriando privilégios nem proprietários.

O backup de dados é cifrado pela aplicação. A documentação de instalação recomenda proteger arquivos de backup, o volume e a chave `APP_ENCRYPTION_KEY`; a chave deve ser guardada separadamente do banco. A recuperação de roles é, portanto, uma atividade complementar, independente do arquivo de backup Synapse. Não trate o arquivo do aplicativo como cópia integral do cluster PostgreSQL.

## Manifesto seguro de roles e privilégios

Mantenha um manifesto separado do dump, produzido por processo operacional aprovado e controlado. Registre apenas os elementos necessários para reconstruir a configuração autorizada, por exemplo:

- identificador de role como placeholder (`<ROLE_DA_APLICACAO>`, `<ROLE_OPERACIONAL>`), sem inferir nomes de produção;
- atributos indispensáveis da role, avaliados individualmente (por exemplo, capacidade de login), sem conceder privilégios administrativos globais por conveniência;
- banco e schemas de destino, com placeholders (`<BANCO_TESTE>`, `<SCHEMA_APP>`, `<SCHEMA_TELEMETRY>`);
- ownership necessário após restore, explicitamente atribuído conforme decisão humana;
- grants mínimos necessários para a aplicação operar, definidos após revisão do desenho de permissões e da versão do app;
- origem, data, responsável, aprovação e versão do manifesto, sem material de autenticação.

O manifesto **não pode registrar senhas em texto claro, hashes de senha, verifiers, tokens, secrets ou material equivalente**. Não exporte nem cole material de autenticação em tickets, logs, terminal compartilhado, controle de versão ou no próprio dump. A criação/definição de credenciais deve ocorrer por canal seguro aprovado, fora do manifesto; se necessário, use mecanismo de gestão de segredos da organização.

Restrinja o manifesto a operadores explicitamente autorizados, com permissões de sistema equivalentes a leitura/escrita apenas pelo proprietário operacional (por exemplo, modo `0600` em POSIX e diretório restrito). Armazene-o em repositório operacional protegido ou cofre aprovado, com criptografia em repouso, controle de acesso, trilha de auditoria, retenção definida e cópia de segurança. Não o publique no repositório da aplicação nem o armazene ao lado de dumps acessíveis amplamente. Compartilhe somente cópias necessárias e remova cópias temporárias de modo seguro conforme a política local.

## Preparação e ordem de recuperação

1. **Confirme o escopo e a autorização humana.** Identifique por procedimento aprovado o cluster de destino e confirme explicitamente que é um cluster isolado/de teste, sem conexão ao banco real ou à produção. Confirme a aprovação para restaurar os dados e para recriar/alterar roles e grants. Em caso de ambiguidade, pare; não prossiga com comandos.
2. **Proteja o ponto de retorno.** Antes de qualquer mudança, confirme que existe backup íntegro e recuperável do ambiente de destino e que os arquivos e chaves necessários estão disponíveis sob acesso restrito. A implementação do restore do app cria uma cópia de segurança dos schemas selecionados antes de restaurar; isso não substitui backup completo do cluster nem autoriza a operação. Nenhum comando destrutivo deve ser executado sem backup e aprovação humana explícita.
3. **Revise o manifesto e reduza privilégios.** Compare o manifesto aprovado com a necessidade da aplicação. Não copie automaticamente roles ou privilégios de produção para um ambiente de teste. Prefira roles sem privilégios globais; conceda somente acesso necessário ao banco e aos schemas/tabelas pertinentes. Evite superuser, criação de roles/bancos e privilégios amplos, salvo necessidade documentada e aprovação específica.
4. **Recrie primeiro as roles necessárias**, usando placeholders até que o inventário aprovado forneça os nomes corretos. Aplique apenas atributos aprovados. Defina credenciais pelo mecanismo seguro adotado pela organização; jamais inclua segredos ou hashes em comandos registrados, manifesto, histórico de shell, logs ou documentação.
5. **Aplique ownership e grants mínimos separadamente**, somente depois de confirmar as roles e objetos de destino. Como o dump foi criado com `--no-owner --no-privileges`, não espere que a restauração faça isso. Verifique explicitamente o efeito pretendido antes de cada alteração de privilégios.
6. **Restaure os dados de aplicação antes da telemetria.** O fluxo do aplicativo opera sobre os schemas `app` e `telemetry`; restaure e valide `app` primeiro, para disponibilizar a estrutura operacional principal, e então restaure/valide `telemetry`. Se estiver usando o restore integrado que recebe o arquivo completo, ele seleciona ambos os schemas na mesma operação: nesse caso, não execute uma segunda restauração separada sem plano aprovado. Não adapte ou rode comandos de `pg_restore` diretamente contra produção.
7. **Valide após a restauração** conforme a seção abaixo, sem liberar tráfego real ou agentes até aprovação do responsável.

Esta ordem é uma orientação operacional para uma recuperação controlada, não uma afirmação de que o aplicativo implemente restauração independente por schema. O helper atual restaura os dois schemas em uma operação de `pg_restore`, numa única transação.

## Validação pós-restore

Em cluster isolado/de teste, com autorização confirmada, valide pelo menos:

- integridade e legibilidade do arquivo antes da operação; a implementação usa `pg_restore --list` e verifica os schemas e tabelas mínimos esperados;
- existência de `app` e `telemetry`, estrutura necessária e registros coerentes com o ponto de recuperação aprovado;
- conectividade da aplicação com a role de teste e capacidade estritamente necessária de leitura/escrita, sem privilégios adicionais;
- ownership e ACL/grants resultantes, comparando-os ao manifesto aprovado e verificando que não há concessões inesperadas;
- inicialização e fluxos funcionais essenciais em ambiente de teste, incluindo consulta de dados da aplicação e gravação/consulta de telemetria conforme aplicável;
- logs e auditoria operacional sem credenciais, hashes ou material secreto;
- encerramento da validação, isolamento contínuo e decisão formal antes de qualquer promoção ou conexão a outro ambiente.

Registre resultado, ambiente de teste, versão do backup, responsável, aprovação e limitações da validação. Não declare uma recuperação bem-sucedida apenas porque o comando terminou sem erro; confirme os dados, acesso e privilégios observáveis.

## Limites e proibições

- Nunca conecte este procedimento a um banco real/produção sem autorização específica e plano aprovado; este guia orienta restauração somente em cluster isolado/de teste após confirmação humana.
- Não execute operações destrutivas sem backup recuperável e aprovação humana explícita. `pg_restore` do aplicativo utiliza `--clean --if-exists`; isso pode remover objetos nos schemas selecionados do destino, reforçando a exigência de isolamento e confirmação.
- Não use este dump como substituto de backup completo do cluster, nem suponha que ele recupere roles, ownership ou ACLs.
- Não registre ou transmita senhas, hashes de senha, segredos ou tokens no manifesto, em comandos, logs ou documentação.
- A configuração de roles e grants depende do inventário e da política aprovados para cada ambiente; este documento não inventa nomes, senhas, ownership nem privilégios de produção.

> **Não executado/validado em produção:** a criação deste documento foi uma revisão textual dos arquivos vinculados. Nenhuma conexão a banco, `pg_dump`, `pg_restore`, recriação de roles ou teste de banco foi executado; nada foi validado contra produção.
