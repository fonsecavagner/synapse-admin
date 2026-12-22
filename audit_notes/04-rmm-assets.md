# Auditoria de ativos, onboarding e capacidades RMM

**Conclusão:** O checkout implementa inventário operacional e monitoração de endpoints via agente/SNMP, com onboarding criptográfico, coleta e atualização controlada. Não implementa uma plataforma de RMM de propósito geral: não há console/shell remoto interativo, controle remoto de tela, implantação ampla de software nem remoção remota do agente. Os riscos mais relevantes estão em revalidar escopo de cliente em cada mutação e em remover cadastro sem retirar o agente do endpoint.

A revisão foi estática; nenhum banco foi acessado e nenhum arquivo de código foi alterado. As prioridades refletem impacto e exposição provável: P0 crítico, P1 alto, P2 moderado, P3 baixo. Quando se descreve uma ausência de capacidade, ela é limitada ao código inspecionado, não uma afirmação sobre todo o produto comercial de terceiros.

## Achados

### 1. Mutação de políticas de agente sem revalidação explícita do escopo no ponto de gravação — P2

`monitoring_ui.py:5337-5349` chama `update_agent_policy` com `mid` derivado da lista de máquinas já filtrada, mas não chama `_machines_in_allowed_scope` nem verifica o cliente dentro da gravação. A mesma característica aparece nos botões de remoção/inclusão de alvos SNMP (`monitoring_ui.py:5430-5443`, `5474-5515`) e nos pedidos/cancelamentos de atualização (`5361-5367`, `5380-5386`). O helper de escopo existe em `monitoring_ui.py:998-1010` e é usado em outras mutações do próprio módulo, por exemplo em `4681-4687`.

**Impacto:** a tela reduz a exposição por filtragem prévia, mas a operação não aplica defesa em profundidade se o escopo do usuário mudar entre renderização e gravação, ou se a interface mantiver estado obsoleto. O efeito potencial inclui mudar coleta/SNMP ou solicitar atualização em ativo de outro cliente. Não há evidência de endpoint público que aceite esse `machine_id`; o risco observado é de autorização no fluxo de interface sob condição de concorrência/estado antigo.

**Recomendação:** conferir permissão de módulo e proprietário atual (`machine_id → client_id`) dentro da transação antes de toda mutação, incluindo provisionamento, política, SNMP, atualização, revogação e reemissão. Centralizar essa verificação em funções de serviço para que novas telas não dependam apenas de listas filtradas.

### 2. Alteração e exclusão de credenciais de acesso não repetem o teste de cliente autorizado — P2

A leitura e revelação de senha são filtradas por cliente e a revelação faz nova checagem (`app.py:8022-8033`, `8049-8074`). O cadastro também testa o cliente da máquina no momento da inserção (`8133-8138`). Já edição e exclusão operam pelo `access_id` sem refazer a junção com a máquina e o teste `is_client_allowed` (`8210-8215`, `8225-8232`).

**Impacto:** nas mesmas condições de estado obsoleto ou mudança concorrente de escopo, um usuário com edição pode alterar ou excluir credencial fora do escopo que possuía quando abriu o registro. O caminho normal lista apenas registros filtrados; a falha é a ausência de autorização local à mutação.

**Recomendação:** atualizar/excluir com predicado de proprietário autorizado ou consultar e validar `accesses → machines.client_id` dentro da transação, antes de gravar. Reaplicar a verificação em cada ação, sem confiar no objeto da tela.

### 3. Excluir o cadastro da máquina não desinstala o agente no endpoint — P2

A exclusão da máquina é permanente, exige confirmação e pode remover acessos vinculados (`app.py:7833-7838`, `7911-7924`). `agent_registrations.machine_id` usa `ON DELETE CASCADE` (`telemetry.py:255-295`), o que elimina o vínculo e as chaves registradas no servidor. A API de ingestão rejeita agentes desconhecidos (`telemetry.py:2680-2685`), e o código de protocolo rejeita mensagens antigas de controle remoto (`2755-2760`). O binário oferece `uninstall-service` como comando local (`synapse-agent/cmd/synapse-agent/main.go:49-52, 88-90`), mas a interface de exclusão não o agenda nem executa.

**Impacto:** o agente pode continuar instalado e tentando conectar após a exclusão do cadastro; dados locais/configuração não são removidos pelo servidor. Isso deixa trabalho manual de limpeza e pode gerar ruído operacional. A exclusão em si não preserva um mecanismo de revogação no servidor, pois o registro é apagado em cascata.

**Recomendação:** separar “desativar/revogar agente” de “apagar cadastro”; manter tombstone e trilha de revogação, instruir ou orquestrar desinstalação autenticada quando online, e mostrar estado de limpeza pendente para endpoints offline. Documentar o procedimento local para remoção definitiva.

### 4. Inventário de ativos é principalmente cadastro administrativo e snapshot básico — P2

O formulário de máquina registra cliente, identificadores, nome, hostname, SO, IP, série, serviços e relações de virtualização (`app.py:7540-7576`, `7601-7609`). A coleta no agente descreve inventário básico de hardware em `synapse-agent/internal/collector/hardware.go:18-19`; a tela indica quando esse inventário ainda não chegou (`monitoring_ui.py:3960-3973`). A inspeção também encontrou telemetria, estados e plugins, mas não uma rotina de descoberta corporativa/autoprovisionamento ou inventário completo de software com reconciliação e ciclo de vida.

**Impacto:** o cadastro depende de entrada/importação/pareamento operacional e a visão de hardware depende de telemetria coletada. Isso é adequado a cadastro enxuto e monitoramento, mas pode deixar ativos desconhecidos, duplicados ou desatualizados sem processo externo de descoberta e reconciliação.

**Recomendação:** definir fonte de verdade e rotina de descoberta/importação com deduplicação, proprietário, última observação, estado gerenciado/não gerenciado e retenção/histórico. Se cobertura de software/licenciamento for requisito, separar isso de métricas de monitoração e testar coleta por plataforma.

### 5. O nível “editar monitoração” habilita mudanças operacionais de grande alcance — P2

A aba de agentes fica disponível a quem tem `can_edit_monitoring` ou é admin (`monitoring_ui.py:4044-4045`). O formulário grava política do host e checks remotos (`5320-5351`); existem plugins/scripts de agente cuja execução remota exige habilitação local explícita e validação de hash/assinatura, conforme descrição da interface (`monitoring_ui.py:4380-4385`, `4640-4663`) e validação no agente (`synapse-agent/internal/collector/plugins.go:189-223`). Revogar/reemitir chaves, por sua vez, é reservado a administrador (`monitoring_ui.py:5520-5535`).

**Impacto:** a separação entre monitoramento e administração de chaves é positiva, mas a permissão de edição de monitoramento também permite alterar política e, com plugin remoto autorizado no host, entregar código de monitoração executável. Um técnico com essa permissão tem capacidade mais ampla que simples ajuste de limiares.

**Recomendação:** documentar o poder efetivo da permissão, segregar gestão de políticas e execução/implantação de plugins, exigir revisão/aprovação para scripts e restringir atribuição por cliente/host. Preservar o opt-in local do agente e registrar autor, hash e escopo da implantação.

### 6. Token e chaves têm controles razoáveis, mas onboarding é manual e a confiança depende do servidor/configuração local — P3

O provisionamento gera token aleatório, guarda somente hash e limita validade a 1–168 horas (`telemetry.py:1301-1378`). O token é de uso único na negociação X25519/Ed25519, e segredos de sessão/chaves privadas são cifrados com Fernet (`2127-2247`). A API não expõe o serviço em endereço externo sem certificado TLS (`agent_api.py:555-596`); o agente requer HTTPS com validação TLS no cliente (`synapse-agent/internal/transport/update_test.go:84-97`). A interface revela o token apenas uma vez e orienta não desabilitar TLS (`monitoring_ui.py:4102-4125`). Revogação limpa material criptográfico e incrementa geração ao reemitir (`telemetry.py:2014-2124`).

**Impacto:** os controles reduzem reutilização e interceptação, mas o fluxo depende de copiar comando/token e instalar serviço manualmente. O segredo de criptografia do servidor permanece uma dependência operacional central; perda/rotação incompatível pode tornar segredos armazenados ilegíveis. Não foi identificada nessa área uma distribuição automática em lote ou aprovação pós-instalação independente.

**Recomendação:** manter TLS verificado, tratar `APP_ENCRYPTION_KEY` como segredo de recuperação crítica com backup/rotação planejada e documentada, e oferecer onboarding automatizado de lote com expiração, confirmação do ativo e trilha auditável sem persistir token em histórico/log.

### 7. Não confundir gestão de monitoração com acesso remoto de operador — P1 para requisito de controle remoto; P3 como lacuna de categoria

No fluxo do agente, campos legados de terminal/sessão são explicitamente rejeitados (`telemetry.py:2755-2760`). A varredura do código não encontrou console interativo, desktop remoto ou canal de comando ad hoc equivalente. Existem checks e plugins de monitoração com execução limitada/condicionada, que não constituem por si só um recurso de suporte remoto interativo.

**Impacto:** se operadores esperam shell, suporte de desktop, automação de tarefas de correção ou controle remoto, o produto não oferece o fluxo correspondente neste checkout. A ausência é de capacidade funcional, não uma brecha que conceda acesso.

**Recomendação:** nomear e vender a capacidade como monitoramento de endpoints, não como RMM completo. Para adicionar controle remoto, desenhar autorização granular por cliente/ativo, consentimento ou política explícita, auditoria de comandos/sessões, gestão de segredos e controles de abuso antes de reintroduzir canal de execução.

## Comparação de categoria em documentação oficial

| Dimensão | Código deste checkout | Documentação oficial comparada |
|---|---|---|
| Escopo por cliente/usuário | `client_scope.py:130-172` fornece escopo por cliente; páginas de ativos aplicam filtros e algumas ações verificam o proprietário. Há lacunas de revalidação em mutações descritas acima. | Tactical RMM documenta roles com clientes/sites permitidos e efeitos de escopo; sua API herda permissões do usuário escolhido. [1] [2] |
| Onboarding | Token manual de uso único, agente instalado localmente, comunicação HTTPS e telemetria autenticada. | NinjaOne documenta agente como pré-requisito de gestão, diversos guias de instalação e opções de tokenização/aprovação; ManageEngine documenta instalação automática, manual, GPO, intervalo IP, compartilhamento, SCCM/MDT e outros métodos. [3] [4] |
| Remoção | Apagar máquina remove o cadastro/vínculo no servidor; não agenda desinstalação remota. Existe comando local para desinstalar serviço. | NinjaOne documenta que excluir remove informações do console e desinstala agente quando online; se offline, a remoção fica em fila até reconectar. [5] |
| Inventário e ações | Registro de máquina + hardware básico e métricas. Não há controle remoto de tela/terminal encontrado. Plugins executáveis são opt-in local. | ManageEngine separa permissões de inventário, ferramentas, compartilhamento remoto e instalação/desinstalação do agente. Tactical documenta API para ações como comandos/scripts sob permissões do usuário. [2] [6] |

Essa comparação é de categoria e documentação, não teste dos produtos comerciais. Não implica que cada recurso documentado esteja licenciado ou habilitado em toda instalação.

## Referências

[1]: https://docs.tacticalrmm.com/functions/permissions/ "Tactical RMM User Roles and Permissions"
[2]: https://docs.tacticalrmm.com/functions/api/ "Tactical RMM API Access"
[3]: https://www.ninjaone.com/docs/endpoint-management/device-enrollment-management-resources/ "NinjaOne Device Enrollment and Management Resource Catalog"
[4]: https://www.manageengine.com/products/desktop-central/help/cloud/device-onboarding/agent-installation.html "ManageEngine Endpoint Central Agent Installation Methods"
[5]: https://www.ninjaone.com/docs/endpoint-management/delete-or-remove-a-device/ "NinjaOne Delete or Remove a Device"
[6]: https://www.manageengine.com/products/desktop-central/help/configuring_desktop_central/user-roles-2.html "ManageEngine Endpoint Central User Roles and Permissions"
