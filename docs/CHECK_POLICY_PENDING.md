# Resolução de `check_policy_pending`

> **Registro histórico (não é guia vigente).** A política atual inclui checks REST, plugins, SCA e configurações nativas, não um catálogo DNS/TCP/TLS/HTTP/SSH. Consulte **INSTALACAO_AGENTES.md** para instalação e recursos atuais.
> Não use `check_policy_pending` para diagnosticar um check DNS/TCP/TLS/HTTP/SSH removido; confira a geração de chave, a última telemetria e os recursos suportados. Não presuma `check_policy_applied`.

`check_policy_pending` informa que o agente **ainda não aplicou ou confirmou a impressão digital (fingerprint) da política assinada atual do servidor**. Esses resultados não são gerados pela política atual; o estado de sincronização não representa falha de um alvo DNS/TCP/TLS/HTTP/SSH.

## Resolução ordenada

Faça as etapas em ordem e valide o estado no painel após cada novo contato:

1. **Confira cadastro e estado da máquina.** Na interface, confirme que o host correto está registrado e habilitado para monitoramento via agente, sem duplicidade ou associação incorreta.
2. **Confira o último contato.** Verifique no painel o horário da última telemetria e se o agente está online. Se estiver desatualizado, investigue a conectividade antes de alterar configuração.
3. **Confira versão e suporte.** Verifique a versão instalada e compare o sistema/arquitetura com o manifesto de release publicado. Atualizações só devem ser consideradas após as verificações seguintes e revisão administrativa.
4. **Aguarde o próximo ciclo de telemetria.** O agente precisa contatar o servidor e enviar uma coleta autenticada. Confira novamente o estado e o fingerprint após esse ciclo.
5. **Valide a saída de rede e TLS: DNS, proxy e firewall.** Resolva o nome do servidor e confirme que a máquina consegue iniciar conexão TCP/HTTPS de saída para `https://<servidor>:8766` (ou URL/porta configuradas). Verifique proxy corporativo, regras de firewall e inspeção TLS; permita a saída do cliente até o servidor. **Não é necessário abrir portas de entrada no cliente.** Confirme que o relógio do cliente e do servidor está sincronizado (tolerância de ±5 minutos) e que o certificado apresentado é válido, não expirou e encadeia para uma CA confiável. Para CA interna ou certificado autoassinado, use a CA/certificado aprovado e configurado para o agente; não desative a validação TLS.
6. **Inspecione os logs do agente no cliente e os logs do servidor.** Procure erros de resolução, conexão, autenticação, relógio, certificado ou rejeição de política no horário do contato. Correlacione horário e host no servidor; não copie segredos para chamados ou logs compartilhados.
7. **Compare a configuração desejada.** Na interface, confira as verificações habilitadas na política atual contra as efetivamente disponíveis/habilitadas no cliente. Não conclua falha do alvo com base apenas em linhas ausentes enquanto a política não estiver confirmada.
8. **Se o contato foi bem-sucedido, mas continua pendente**, reinicie o serviço de forma segura (com privilégios administrativos), sem apagar identidade, configuração ou fila local. Aguarde a reconexão e execute **uma** coleta manual (`once`); verifique novamente o painel e os logs.
9. **Somente se ainda persistir**, solicite revisão de um administrador e, após aprovação, atualize o agente por procedimento oficial. Confirme compatibilidade com o manifesto publicado e valide o resultado após a próxima telemetria.

## Comandos de diagnóstico

Execute como administrador/root quando necessário. Os nomes de serviço usados pela instalação padrão são: Linux `SynapseAgent.service`; Windows `SynapseAgent`; FreeBSD `SynapseAgent`; macOS `SynapseAgent` (label do `launchd`). No exemplo manual de OpenBSD desta documentação, o serviço rc.d chama-se `synapse_agent`. `once` solicita uma coleta pontual; `status` mostra o estado local. Eles não substituem a confirmação de telemetria autenticada no servidor.

### Linux (systemd)

```bash
sudo systemctl status SynapseAgent.service --no-pager
sudo journalctl -u SynapseAgent.service -n 100 --no-pager
sudo /usr/local/bin/synapse-agent status --config /etc/synapse-agent/config.json
sudo /usr/local/bin/synapse-agent once --config /etc/synapse-agent/config.json
# Reinício seguro, apenas se necessário:
sudo systemctl restart SynapseAgent.service
```

### Windows (PowerShell como Administrador)

```powershell
Get-Service -Name SynapseAgent
Get-WinEvent -LogName Application -MaxEvents 100 |
  Where-Object { $_.ProviderName -match 'Synapse|synapse' } |
  Select-Object -First 30 TimeCreated, ProviderName, Id, LevelDisplayName, Message
& "$env:ProgramFiles\SynapseAgent\synapse-agent.exe" status --config "$env:ProgramData\SynapseAgent\config.json"
& "$env:ProgramFiles\SynapseAgent\synapse-agent.exe" once --config "$env:ProgramData\SynapseAgent\config.json"
# Reinício seguro, apenas se necessário:
Restart-Service -Name SynapseAgent
```

Se o provedor do agente não aparecer no log `Application`, consulte também os logs de serviço/eventos disponíveis na instalação; não presuma que todo build use o mesmo provedor.

### FreeBSD (`rc.d`)

```sh
sudo service SynapseAgent status
sudo tail -n 100 /var/log/messages
sudo /usr/local/bin/synapse-agent status --config /usr/local/etc/synapse-agent/config.json
sudo /usr/local/bin/synapse-agent once --config /usr/local/etc/synapse-agent/config.json
# Reinício seguro, apenas se necessário:
sudo service SynapseAgent restart
```

Consulte o destino de log configurado pelo serviço, se diferente de `/var/log/messages`.

### OpenBSD (`rcctl`)

```sh
doas rcctl check synapse_agent
doas tail -n 100 /var/log/messages
doas /usr/local/bin/synapse-agent status --config /etc/synapse-agent/config.json
doas /usr/local/bin/synapse-agent once --config /etc/synapse-agent/config.json
# Reinício seguro, apenas se necessário:
doas rcctl restart synapse_agent
```

O nome/registro exato do serviço pode variar conforme a instalação; confira o serviço rc.d registrado e use o nome correspondente com `rcctl`.

### macOS (`launchd`)

```bash
sudo launchctl list | grep -i SynapseAgent
sudo log show --last 1h --style compact --predicate 'process CONTAINS[c] "synapse-agent"'
/usr/local/bin/synapse-agent status --config /Library/Application\ Support/SynapseAgent/config.json
sudo /usr/local/bin/synapse-agent once --config /Library/Application\ Support/SynapseAgent/config.json
# Reinício seguro do daemon instalado pelo pacote:
sudo launchctl unload /Library/LaunchDaemons/SynapseAgent.plist
sudo launchctl load /Library/LaunchDaemons/SynapseAgent.plist
```

O pacote padrão registra o label `SynapseAgent` em `/Library/LaunchDaemons/SynapseAgent.plist`. Instalações personalizadas podem usar outro label ou caminho; confirme o arquivo instalado antes de reiniciar.

## Plataformas e resultado esperado

Arquiteturas suportadas: **Linux amd64/arm64, Windows amd64/arm64, FreeBSD amd64/arm64, OpenBSD amd64 e macOS amd64/arm64**. Confirme sempre a correspondência exata entre SO/arquitetura e o **manifesto de release publicado**; não instale um binário apenas por semelhança de arquitetura.

O diagnóstico de sincronização da política atual deve conferir o agente, a geração de chave, a última telemetria e os recursos de monitoração suportados; não presuma `check_policy_applied`.

**Segurança:** nunca compartilhe tokens de pareamento, chaves privadas, credenciais, senhas ou conteúdo sensível de `config.json`. Não faça edições ad hoc no banco de dados de produção nem altere registros para remover o estado pendente.

Para instalação, configuração e detalhes por plataforma, consulte [Instalação dos Agentes (`INSTALACAO_AGENTES.md`)](INSTALACAO_AGENTES.md).
