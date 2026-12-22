# Triagem de segurança dos scripts enviados aos agentes

O Synapse verifica cada plugin remoto antes de persistir, habilitar ou enviar seu conteúdo ao agente. Correspondências conhecidas e falhas do scanner bloqueiam o envio e geram ocorrências para administradores. A triagem lê os bytes como texto; não executa o script no servidor. Modelos prontos e scripts personalizados passam pela mesma revisão e triagem.

## Como a triagem funciona

Na primeira inicialização do schema de telemetria, o sistema cria no PostgreSQL as tabelas `telemetry.agent_plugin_scan_rules` e `telemetry.agent_plugin_scan_events` e cadastra as regras iniciais. O catálogo contém a expressão de detecção, uma descrição, severidade, fonte e licença declarada, além de pequenos exemplos indicativos. O sistema registra o SHA-256 do conteúdo analisado e a fase da verificação, sem armazenar cópias extras do script no log do scanner.

A triagem é aplicada em três momentos:

1. Ao salvar um plugin ou tentar habilitá-lo pela interface.
2. Quando a função de cadastro ou ativação recebe um plugin habilitado.
3. Imediatamente antes de compor o payload de plugins remotos que será entregue ao agente.

A verificação na entrega é a barreira final. Se houver correspondência, erro de regra, limite de tamanho excedido ou erro/timeout do ClamAV instalado, o plugin é omitido do payload. As ocorrências são persistidas em `agent_plugin_scan_events`; a interface administrativa mostra até 100 ocorrências recentes na seção **Triagem de scripts · ocorrências para administradores**, na área de plugins remotos.

O catálogo inicial usa heurísticas originais do Synapse para padrões de download e execução dinâmica em PowerShell, comandos PowerShell codificados, shells reversos, extração de credenciais, webshell PHP, desativação do Defender e exclusão de cópias de sombra. As referências MITRE ATT&CK ajudam a descrever as técnicas associadas. ATT&CK, LOLBAS e GTFOBins descrevem comportamentos e ferramentas de uso dual; não são bases completas de assinaturas de scripts maliciosos.

## ClamAV opcional

Se `clamscan` estiver instalado no servidor, o sistema também envia o arquivo temporário de triagem ao ClamAV. O arquivo temporário usa permissões restritas, tem remoção garantida após a leitura e não é executado. A verificação tem timeout de 12 segundos. Um resultado infectado ou erro bloqueia o envio. Sem ClamAV, as regras locais continuam ativas e a tela administrativa informa que o mecanismo externo está indisponível.

Em Debian ou Ubuntu, instale o ClamAV pelos repositórios oficiais da distribuição e mantenha as definições atualizadas pelo serviço `freshclam` fornecido pelo pacote. Exemplo:

```bash
sudo apt update
sudo apt install clamav clamav-freshclam
sudo systemctl enable --now clamav-freshclam
sudo systemctl status clamav-freshclam
```

Os nomes dos pacotes e serviços podem variar entre versões e distribuições. Consulte a documentação do fornecedor do sistema. Valide a atualização de assinaturas e uma verificação local antes de habilitar a integração. O aplicativo não instala ClamAV, não atualiza assinaturas e não distribui seus bancos de definições. O ClamAV é complementar; um banco desatualizado, indisponível ou incapaz de ler o arquivo não produz aprovação.

A biblioteca de assinaturas do ClamAV segue um regime de atualização próprio. Não copie nem redistribua os bancos oficiais junto com o Synapse sem autorização e revisão dos termos aplicáveis. Para operação interna, use os mecanismos oficiais `freshclam` ou um espelho privado de acordo com a documentação atual do ClamAV.

## Regras no PostgreSQL e administração

O catálogo é carregado no schema `telemetry`. Cada regra contém, no mínimo, `rule_key`, padrão, descrição, severidade, fonte, URL de referência, informação de licença, exemplo indicativo, estado habilitado e datas de criação/atualização. As regras padrão são idempotentes: a inicialização do schema atualiza os metadados e exemplos sem apagar eventos de triagem.

Os eventos permitem identificar plugin, nome, SHA-256, fase, resultado, regra que correspondeu, mecanismo, usuário administrativo e horários da primeira e última ocorrência. Repetições da mesma combinação de conteúdo, fase, resultado e regra atualizam o contador, em vez de criarem uma linha duplicada. Resultados `clean` são registrados ao salvar ou ativar. O ciclo de entrega revalida o conteúdo, mas não grava um novo evento limpo em cada consulta periódica do agente, reduzindo escritas repetitivas no PostgreSQL.

A interface administrativa exibe eventos não limpos e permite ao administrador revisar descrição, fase, regra, mecanismo e hash. Ela não oferece liberação automática de um script bloqueado. Corrija o código, submeta novamente e faça uma revisão independente antes de atribuí-lo a máquinas. Não desabilite uma regra como forma de liberar um plugin sem compreender o impacto e registrar a justificativa no processo administrativo.

## Execução no agente sem sandbox

Por solicitação operacional, plugins remotos são executados localmente pelo agente sem exigir bubblewrap, containers ou outro sandbox. A atribuição do plugin a uma máquina continua opt-in e depende da política autenticada do servidor; o administrador também precisa habilitar o plugin. O agente verifica a integridade SHA-256 do conteúdo recebido na resposta autenticada e executa o interpretador configurado com timeout, limite de saída e encerramento de processos filhos.

**Isso não isola o código.** O script executa com a identidade e os privilégios do serviço do agente, com acesso aos arquivos, processos e recursos permitidos a essa conta e, conforme as permissões do host, pode alterar dados, desativar serviços, acessar credenciais ou comprometer a máquina. Timeout, limite de saída, criptografia, assinatura, hash e triagem estática não reduzem esses privilégios e não tornam o script seguro. Os diretórios e recursos que o serviço consegue acessar devem ser considerados acessíveis pelo script.

Apenas administradores podem cadastrar, editar, habilitar, desabilitar ou excluir scripts. O formulário de modelos prontos e o de scripts personalizados exigem que o administrador confirme explicitamente que revisou o código e compreende a execução local sem sandbox. A confirmação é registrada na auditoria do sistema. A habilitação e a triagem são repetidas antes da entrega; atribuir o plugin a um agente autoriza a execução na próxima sincronização de política. O administrador pode bloquear emergencialmente plugins remotos no agente com `synapse-agent plugins mode --allow-remote=false`.

Antes de autorizar execução em produção, revise o conteúdo completo e sua origem, teste em uma máquina descartável, use conta de serviço com privilégios mínimos, restrinja por permissões os arquivos/diretórios e segredos alcançáveis, mantenha cópias recuperáveis e atribua somente a hosts necessários. A auditoria é baseada em indicadores conhecidos e pode produzir falsos positivos ou deixar passar código nocivo; não existe garantia de cobertura universal. Administradores são responsáveis por avaliar efeitos colaterais e impacto operacional.

## Limites e resposta a falsos positivos

Nenhuma assinatura ou heurística detecta todos os scripts nocivos. Código novo, ofuscado, cifrado, gerado dinamicamente ou baixado em tempo de execução pode escapar das regras. Uma regra também pode detectar uma sequência legítima em um script administrativo. Um resultado limpo não comprova que o plugin seja seguro, e scripts aprovados ainda exigem revisão de origem, permissões, efeitos colaterais e necessidade operacional. Como a execução ocorre sem sandbox, uma falha de detecção pode afetar o host com os privilégios do serviço do agente.

Quando houver bloqueio possivelmente incorreto:

1. Abra a ocorrência no painel administrativo e confira a regra, o hash, o mecanismo e a fase.
2. Compare o hash e o conteúdo com a versão revisada do repositório ou da solicitação original.
3. Revise o trecho correspondente e remova comportamento desnecessário ou reescreva-o de modo explícito e seguro.
4. Se o indicador estiver incorreto, registre a justificativa e altere o catálogo por um procedimento de mudança controlado. Teste a regra e um caso benigno antes de distribuir a mudança.
5. Salve novamente o plugin e confirme que uma verificação nova foi registrada antes de atribuí-lo a qualquer agente.

Não use o servidor Synapse para executar plugins como teste. A triagem não é sandbox nem ambiente de análise dinâmica.

## Fontes, origem e licenças

As regras embutidas são expressões heurísticas originais do Synapse, escritas para este projeto sob a licença GNU AGPL-3.0 do sistema. A pesquisa consultou documentação oficial de [YARA](https://yara.readthedocs.io/en/stable/), [ClamAV](https://docs.clamav.net/manual/Signatures.html), [AMSI/Defender](https://learn.microsoft.com/en-us/defender-endpoint/amsi-on-mdav) e [MITRE ATT&CK](https://attack.mitre.org/). As fontes ajudam a caracterizar mecanismos e técnicas, mas não foram copiadas como regras externas para o catálogo inicial.

YARA, AMSI/Defender e coleções comunitárias de regras YARA não são integradas a esta versão. A pesquisa encontrou requisitos de licenciamento diferentes entre catálogos, dependência de Windows/provedor antimalware para AMSI e riscos específicos de regras YARA compiladas não confiáveis. Não importe regras de terceiros sem revisar a origem, a licença de cada regra, a compatibilidade do mecanismo e o processo de atualização. Veja as notas de pesquisa locais em `research/` para os detalhes examinados.

## Referências técnicas

- YARA: [documentação oficial](https://yara.readthedocs.io/en/stable/) e [aviso sobre regras compiladas](https://yara.readthedocs.io/en/stable/commandline.html).
- ClamAV: [formatos de assinatura](https://docs.clamav.net/manual/Signatures.html), [verificação de arquivos](https://docs.clamav.net/manual/Usage/Scanning.html) e [gestão de assinaturas](https://docs.clamav.net/manual/Usage/SignatureManagement.html).
- Microsoft: [integração AMSI com Defender](https://learn.microsoft.com/en-us/defender-endpoint/amsi-on-mdav).
- MITRE ATT&CK: [base de técnicas](https://attack.mitre.org/).
- Licença do projeto: [`LICENSE`](../LICENSE), GNU AGPL-3.0.
