# Teste SNMP temporário e chamados automáticos

## Testar comunicação SNMP pelo agente

Em **Monitoração → Administração → Agentes, chaves e SNMP**, abra a configuração da máquina e selecione ou cadastre um alvo SNMP. O botão **Testar comunicação no agente** envia um pedido one-shot ao agente Synapse já pareado.

O agente executa uma consulta SNMP com limite de 12 segundos. A interface informa somente **comunicação realizada com sucesso** ou **não foi possível estabelecer comunicação**. O resultado não entra em tabelas de telemetria, amostras, alertas ou descoberta. O nome usado para o teste é temporário.

O pedido expira após cinco minutos. Se o agente estiver offline, o sistema mostra que o pedido expirou. O ciphertext do alvo é apagado do banco depois que o pedido é entregue, falha na validação ou expira. A configuração permanente do alvo só muda quando o administrador clica em **Salvar alvo SNMP**.

O formulário mascara community e senhas v3. Ao editar alvo SNMP v1/v2c, deixar a community vazia preserva o segredo atual. Informar outra community substitui a anterior. O sistema não mostra o valor secreto existente.

## Configurar chamados por transição

Na seção **Integração automática com chamados**, somente um administrador global pode habilitar a política. Selecione os tipos de alvo que podem abrir chamados: estado geral do host, itens do agente, alvos SNMP ou alertas de segurança. Escolha WARN, CRIT ou ambos.

Por padrão, um chamado novo só abre em uma transição de OK para WARN/CRIT. A notificação configurada por e-mail ou Telegram também precisa ser elegível e enviada ou enfileirada. Uma relação ativa é mantida para o mesmo cliente, host, tipo e alvo. Quando esse alvo volta a OK, o chamado relacionado é fechado. Desabilitar novas aberturas não remove nem abandona relações já existentes.

A política é armazenada cifrada em `integration_settings`. Se estiver ausente ou inválida, novas aberturas ficam desabilitadas. O processamento de transições continua idempotente para tolerar reenvios de telemetria.

## Classificação e respostas por e-mail

As regras de classificação são avaliadas para cada mensagem que cria um chamado. Podem comparar remetente, domínio, assunto e corpo. Critérios exatos e literais parciais são comparados sem diferenciar maiúsculas/minúsculas, ignorando os prefixos RE:/FWD:/ENC: do assunto; regras de e-mail também consultam o Reply-To quando o From é de formulário. Os tipos regex usam uma gramática restrita: até 256 caracteres, sem grupos ou alternância e com no máximo um quantificador.

Sem uma regra ativa válida, os domínios cadastrados nos clientes funcionam como fallback. Quando mais de uma regra aponta para clientes diferentes, o chamado fica sem cliente e marcado como **Ambígua** para revisão manual.

`In-Reply-To` e `References` têm prioridade. Como fallback, um assunto normalizado com prefixo de resposta pode ser anexado automaticamente somente quando remetente e assunto identificam um único chamado ainda aberto. Correspondências incertas criam um chamado separado com sugestão dos IDs prováveis. Respostas a chamados fechados ou resolvidos não alteram o chamado terminal.
