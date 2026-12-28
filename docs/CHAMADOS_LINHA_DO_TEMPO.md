# Linha do tempo e tempo de atendimento dos chamados

A timeline e o histórico completo aparecem em ordem decrescente: o evento mais recente fica no topo. Administradores veem todos os eventos, incluindo e-mails, anexos (enviados, recebidos do cliente por e-mail ou internos) e alterações administrativas/sistêmicas. Operadores veem somente comentários e atividades, incluindo atividades de máquina vinculadas; eventos administrativos e anexos não são expostos a esses perfis.

O indicador **Tempo de atendimento** soma as durações das atividades do chamado e da atividade de máquina vinculada. A duração deriva da diferença entre início e fim gravados; intervalos inválidos não contribuem. A tela **Relatórios** também oferece período, detalhamento classificável e CSV, sujeito às permissões de acesso por cliente.

O formulário contém uma descrição por atividade, forma de atendimento, causa e resultado. O status é a única fonte do estado do chamado. “Resultado do atendimento” descreve o desfecho operacional e não altera o status. Os horários de início/fim são valores de relógio local; datas de sistema continuam formatadas no fuso do servidor.

## Exibição, edição e reabertura

O seletor **Exibição** separa chamados **Ativos**, **Excluídos**, **Resolvidos**, **Fechados** e **Todos**. “Excluídos” significa arquivados: esses registros continuam preservados e podem ser restaurados. A exclusão permanente remove o registro e não aparece nesse filtro.

Chamados com status **Resolvido** ou **Fechado** são somente leitura para todos os perfis. Apenas um administrador pode reabrir, por uma ação separada que exige justificativa e grava o evento no histórico e na auditoria. Um reply recebido por e-mail em uma thread terminal não modifica o chamado fechado: somente conteúdo novo pode originar um novo chamado.

## Respostas prontas

Somente administradores podem criar e administrar respostas prontas e regras de sugestão. Operadores podem fixar/desafixar modelos nos próprios favoritos. Regras podem combinar status, forma de atendimento e causa; valores em branco significam qualquer valor. Uma sugestão apenas carrega um modelo editável no editor e **nunca envia a resposta automaticamente**. O envio exige ação explícita.

## Instalação nova

O schema completo de chamados — campos encadeados, modelos e favoritos, linha do tempo, anexos e demais relações — é criado no primeiro boot pela inicialização do aplicativo. Não há scripts de migração histórica. Instalações existentes não devem usar os scripts deste pacote para alterar ou converter dados; faça backup e planeje a substituição como uma instalação nova, conforme a política operacional do ambiente.

## Inspiração de UX

Foram usados apenas princípios gerais de centralização, rastreabilidade e frases prontas editáveis. Nenhum código ou texto de produto de terceiros foi copiado. Fontes públicas consultadas: `https://www.deskmanager.com.br/`, `https://www.deskmanager.com.br/perguntas-frequentes/` e `https://www.deskmanager.com.br/blog/frases-prontas-para-atendimento-ao-cliente-whatsapp/`.
