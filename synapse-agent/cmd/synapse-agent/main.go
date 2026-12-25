// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/kardianos/service"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
	"synapse-agent/internal/daemon"
	"synapse-agent/internal/localresults"
	"synapse-agent/internal/transport"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	sub := strings.ToLower(strings.TrimSpace(os.Args[1]))
	args := os.Args[2:]

	var err error
	switch sub {
	case "__apply-agent-update":
		err = daemon.AgentUpdateHelper(args)
	case "enroll":
		err = cmdEnroll(args)
	case "run":
		err = cmdRun(args)
	case "once":
		err = cmdOnce(args)
	case "status":
		err = cmdStatus(args)
	case "checks":
		err = cmdChecks(args)
	case "snmp":
		err = cmdSNMP(args)
	case "plugins":
		err = cmdPlugins(args)
	case "sca":
		err = cmdSCA(args)
	case "install-service":
		err = cmdServiceControl("install", args)
	case "uninstall-service":
		err = cmdServiceControl("uninstall", args)
	case "start-service":
		err = cmdServiceControl("start", args)
	case "stop-service":
		err = cmdServiceControl("stop", args)
	case "version", "-v", "--version":
		fmt.Printf("synapse-agent %s (%s/%s)\n", config.AgentVersion, runtime.GOOS, runtime.GOARCH)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "Subcomando desconhecido: %s\n\n", sub)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Erro: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`Synapse Admin Monitoring Agent v%s (%s/%s)

Uso:
  synapse-agent enroll --server URL --token TOKEN [--interval 60|120|180|300] [--ca-cert PEM] [--config PATH]
  synapse-agent once [--config PATH]
  synapse-agent run [--config PATH]
  synapse-agent status [--config PATH]
  synapse-agent checks results [--config PATH] [--json]
  synapse-agent sca results|rules [--config PATH] [--json]
  synapse-agent sca run [--config PATH] [--save] [--json]   (executa o SCA CIS Nível 1 agora, somente leitura)
  synapse-agent snmp list [--config PATH]
  synapse-agent snmp test --host IP [--port 161] [--version v1|v2c|v3] [credenciais] [--config PATH] (one-shot, não salva alvo)
  synapse-agent snmp add --name NOME --host IP [--port 161] --version v1|v2c|v3 [...] [--config PATH]
  synapse-agent snmp remove --name NOME [--config PATH]
  synapse-agent plugins list [--config PATH]
	synapse-agent plugins mode --allow-remote=true|false [--config PATH]
  synapse-agent install-service [--config PATH]
  synapse-agent uninstall-service [--config PATH]
  synapse-agent start-service | stop-service [--config PATH]

Intervalos aceitos na instalação:
  60  = 1 minuto (padrão)
  120 = 2 minutos
  180 = 3 minutos
  300 = 5 minutos
`, config.AgentVersion, runtime.GOOS, runtime.GOARCH)
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	serverURL := fs.String("server", "", "URL do servidor Synapse Agent API (ex.: https://monitor.empresa.com:8766)")
	token := fs.String("token", "", "Token único de pareamento emitido no Synapse Admin")
	interval := fs.Int("interval", 0, "Intervalo de envio em segundos: 60 (padrão), 120, 180 ou 300")
	caCert := fs.String("ca-cert", "", "Caminho opcional para certificado CA/autoassinado PEM")
	insecure := fs.Bool("insecure", false, "REMOVIDO: use --ca-cert com a CA confiável")
	pluginsDir := fs.String("plugins-dir", "", "Diretório opcional de plugins locais executáveis")
	allowRemotePlugins := fs.Bool("allow-remote-plugins", false, "Remover bloqueio local de plugins; a execução continua dependendo de atribuição administrativa no servidor")
	cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do arquivo config.json")
	interactive := fs.Bool("interactive", false, "Perguntar interativamente os parâmetros ausentes")
	_ = fs.Parse(args)

	reader := bufio.NewReader(os.Stdin)
	if *interactive && strings.TrimSpace(*serverURL) == "" {
		fmt.Print("URL do servidor Synapse (ex.: https://10.0.0.10:8766): ")
		line, _ := reader.ReadString('\n')
		*serverURL = strings.TrimSpace(line)
	}
	if *interactive && strings.TrimSpace(*token) == "" {
		fmt.Print("Token único de pareamento: ")
		line, _ := reader.ReadString('\n')
		*token = strings.TrimSpace(line)
	}
	if *interactive && *interval == 0 {
		fmt.Println("Escolha o intervalo de atualização:")
		fmt.Println("  1) 1 minuto (padrão)")
		fmt.Println("  2) 2 minutos")
		fmt.Println("  3) 3 minutos")
		fmt.Println("  4) 5 minutos")
		fmt.Print("Opção [1]: ")
		line, _ := reader.ReadString('\n')
		choice := strings.TrimSpace(line)
		switch choice {
		case "", "1", "60":
			*interval = 60
		case "2", "120":
			*interval = 120
		case "3", "180":
			*interval = 180
		case "4", "300":
			*interval = 300
		default:
			if v, err := strconv.Atoi(choice); err == nil {
				*interval = v
			}
		}
	}

	if strings.TrimSpace(*serverURL) == "" {
		return fmt.Errorf("--server é obrigatório")
	}
	if strings.TrimSpace(*token) == "" {
		return fmt.Errorf("--token é obrigatório")
	}
	validInterval, err := config.ValidateInterval(*interval)
	if err != nil {
		return err
	}

	// Preserve existing local SNMP targets when re-enrolling after key revocation/reinstall.
	var localSNMP []config.SNMPTarget
	var allowLocalSNMP bool
	var prevAllowRemotePlugins bool
	var prevBlockRemotePlugins bool
	if existing, err := config.Load(*cfgPath); err == nil && existing != nil {
		localSNMP = existing.LocalSNMPTargets
		allowLocalSNMP = existing.AllowLocalSNMP
		prevAllowRemotePlugins = existing.AllowRemotePlugins
		prevBlockRemotePlugins = existing.BlockRemotePlugins
		if *pluginsDir == "" {
			*pluginsDir = existing.PluginsDir
		}
	}

	if *insecure {
		return fmt.Errorf("--insecure foi removido: a verificação TLS é obrigatória; configure HTTPS e use --ca-cert com a CA confiável para PKI privada/autoassinada")
	}
	trimmedURL := strings.TrimRight(strings.TrimSpace(*serverURL), "/")
	if !strings.HasPrefix(strings.ToLower(trimmedURL), "https://") {
		return fmt.Errorf("--server deve usar HTTPS; HTTP não é permitido. Configure HTTPS e use --ca-cert com a CA confiável se necessário")
	}

	cfg := &config.Config{
		ServerURL:          trimmedURL,
		CACertPath:         strings.TrimSpace(*caCert),
		IntervalSeconds:    validInterval,
		AllowLocalSNMP:     allowLocalSNMP,
		LocalSNMPTargets:   localSNMP,
		PluginsDir:         strings.TrimSpace(*pluginsDir),
		AllowRemotePlugins: *allowRemotePlugins || prevAllowRemotePlugins,
		BlockRemotePlugins: prevBlockRemotePlugins && !*allowRemotePlugins,
		ManagedPluginsDir:  collector.DefaultManagedPluginsDir(*cfgPath),
	}

	client, err := transport.NewClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	resp, err := client.Enroll(ctx, cfg, *token)
	if err != nil {
		return err
	}
	if err := config.Save(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Pareamento concluído com sucesso!\n")
	fmt.Printf("  Agent UUID     : %s\n", resp.AgentUUID)
	fmt.Printf("  Geração chave  : v%d\n", resp.KeyGeneration)
	fmt.Printf("  Fingerprint    : %s\n", resp.KeyFingerprint)
	fmt.Printf("  Intervalo      : %ds\n", cfg.IntervalSeconds)
	fmt.Printf("  Configuração   : %s\n", *cfgPath)
	return nil
}

func cmdOnce(args []string) error {
	fs := flag.NewFlagSet("once", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do arquivo config.json")
	_ = fs.Parse(args)

	// Allow collection plus the transport's bounded 120-second ingest window.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	logger := log.New(os.Stdout, "[synapse-agent] ", log.LstdFlags)
	col := collector.New()
	policy, err := daemon.RunOnce(ctx, *cfgPath, col, true, logger)
	if err != nil {
		return err
	}
	fmt.Printf("Envio concluído: status=%s, proximo_intervalo=%ds, alvos_snmp_servidor=%d\n",
		policy.OverallStatus, policy.Config.IntervalSeconds, len(policy.Config.SNMPTargets))
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do arquivo config.json")
	_ = fs.Parse(args)

	// Sem console (serviço do Windows/SCM, systemd, launchd) o stdout é descartado:
	// o log vai para agent.log ao lado do config.json, com rotação.
	logPath := daemon.LogPathFor(*cfgPath)
	var logWriter io.Writer = os.Stdout
	if !service.Interactive() {
		rot, rotErr := daemon.OpenRotatingFile(logPath, daemon.DefaultLogMaxBytes, daemon.DefaultLogBackups)
		if rotErr != nil {
			fmt.Fprintf(os.Stderr, "AVISO: não foi possível abrir o log %s: %v\n", logPath, rotErr)
		} else {
			defer rot.Close()
			logWriter = io.MultiWriter(os.Stdout, rot)
		}
	}
	logger := log.New(logWriter, "[synapse-agent] ", log.LstdFlags)
	logger.Printf("Serviço iniciado (versão %s, config=%s, log=%s).", config.AgentVersion, *cfgPath, logPath)
	prg := &daemon.Program{
		ConfigPath: *cfgPath,
		Logger:     logger,
	}
	svc, err := service.New(prg, daemon.ServiceConfig(*cfgPath))
	if err != nil {
		return err
	}

	if service.Interactive() {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := prg.Start(svc); err != nil {
			return err
		}
		logger.Printf("Executando em modo interativo (config=%s). Pressione Ctrl+C para encerrar.", *cfgPath)
		<-ctx.Done()
		return prg.Stop(svc)
	}
	return svc.Run()
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do arquivo config.json")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	state := "ATIVO"
	if cfg.Revoked {
		state = "REVOGADO (" + cfg.RevokedReason + ")"
	} else if !cfg.IsEnrolled() {
		state = "NÃO PAREADO"
	}
	fmt.Printf("Arquivo config       : %s\n", *cfgPath)
	fmt.Printf("Servidor             : %s\n", cfg.ServerURL)
	fmt.Printf("Estado               : %s\n", state)
	fmt.Printf("Agent UUID           : %s\n", cfg.AgentUUID)
	fmt.Printf("Geração de chave     : v%d\n", cfg.KeyGeneration)
	fmt.Printf("Fingerprint          : %s\n", cfg.KeyFingerprint)
	fmt.Printf("Intervalo            : %ds\n", cfg.IntervalSeconds)
	fmt.Printf("Última sequência     : %d\n", cfg.LastSeq)
	lastOK := cfg.LastSuccessAt
	if lastOK == "" {
		lastOK = "nunca registrado (atualize o agente para acompanhar)"
	}
	fmt.Printf("Último envio aceito  : %s\n", lastOK)
	if strings.TrimSpace(cfg.LastError) != "" {
		fmt.Printf("Último erro de envio : %s (%s)\n", cfg.LastError, cfg.LastErrorAt)
		fmt.Println("                       'Estado: ATIVO' indica apenas o pareamento local; veja o log do serviço abaixo.")
	}
	logPath := daemon.LogPathFor(*cfgPath)
	fmt.Printf("Log do serviço       : %s\n", logPath)
	if tail, err := daemon.TailFile(logPath, 12); err == nil && tail != "" {
		fmt.Println("Últimas linhas do log:")
		fmt.Print(tail)
	}
	fmt.Println("Checks locais        : synapse-agent checks results [--json]")
	snmpMode := "Centralizado pela interface web do servidor (recomendado)"
	if cfg.AllowLocalSNMP {
		snmpMode = "Híbrido (servidor + alvos locais habilitados)"
	}
	fmt.Printf("Modo SNMP            : %s\n", snmpMode)
	fmt.Printf("SNMP do servidor     : %d alvo(s) (coletor_habilitado=%v, cifrado_em_disco=%v)\n", len(cfg.ServerSNMPTargets), cfg.SNMPEnabled, cfg.ServerSNMPSealedB64 != "" || len(cfg.ServerSNMPTargets) == 0)
	fmt.Printf("SNMP local           : %d alvo(s) (ativo=%v)\n", len(cfg.LocalSNMPTargets), cfg.AllowLocalSNMP)
	fmt.Printf("Plugins remotos      : %d sincronizado(s) (execucao_autorizada=%v)\n", len(cfg.ServerPlugins), cfg.AllowRemotePlugins)
	return nil
}

func cmdChecks(args []string) error {
	if len(args) < 1 || strings.ToLower(strings.TrimSpace(args[0])) != "results" {
		return fmt.Errorf("use: synapse-agent checks results [--config PATH] [--json]")
	}
	fs := flag.NewFlagSet("checks results", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do config.json")
	asJSON := fs.Bool("json", false, "Exibir o relatório em JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	report, err := localresults.Load(*cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Printf("Ainda não há resultados locais. Execute 'synapse-agent once --config %s' ou aguarde o próximo ciclo do serviço.\n", *cfgPath)
		return nil
	}
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	fmt.Printf("Última coleta: %s\n", report.CollectedAt)
	fmt.Printf("Agente: %s (%s/%s) · uptime=%d s\n", report.Telemetry.AgentVersion, report.Telemetry.OS, report.Telemetry.Arch, report.Telemetry.UptimeSeconds)
	if len(report.Items) == 0 {
		fmt.Println("Nenhum item de monitoramento foi retornado nesta coleta.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TIPO\tITEM\tORIGEM/PROTOCOLO\tESTADO\tDURAÇÃO\tVALOR/RESULTADO")
	for _, result := range report.Items {
		kind := result.Type
		switch result.Type {
		case "plugin":
			kind = "Plugin"
		case "snmp":
			kind = "SNMP"
		case "sca":
			kind = "SCA"
		case "service":
			kind = "Serviço"
		case "disk":
			kind = "Disco"
		case "interface":
			kind = "Interface"
		case "system":
			kind = "Sistema"
		case "process":
			kind = "Processo"
		}
		origin := result.Protocol
		if result.Source != "" {
			origin = result.Source
		}
		if result.PluginID != "" {
			origin += " id=" + result.PluginID
		}
		if origin == "" {
			origin = "-"
		}
		parts := make([]string, 0, len(result.Metrics)+1)
		if result.Detail != "" {
			parts = append(parts, result.Detail)
		}
		for _, metric := range result.Metrics {
			value := fmt.Sprintf("%s=%g%s", metric.Name, metric.Value, metric.Unit)
			if metric.Warn != nil {
				value += fmt.Sprintf(" warn=%g", *metric.Warn)
			}
			if metric.Crit != nil {
				value += fmt.Sprintf(" crit=%g", *metric.Crit)
			}
			parts = append(parts, value)
		}
		detail := "-"
		if len(parts) > 0 {
			detail = strconv.Quote(strings.Join(parts, "; "))
		}
		duration := "-"
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			kind, strconv.Quote(result.Name), strconv.Quote(origin),
			strconv.Quote(result.Status), duration, detail)
	}
	return w.Flush()
}

func cmdPlugins(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("use: synapse-agent plugins <list|mode> [flags]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch action {
	case "list":
		fs := flag.NewFlagSet("plugins list", flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do config.json")
		_ = fs.Parse(rest)
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		fmt.Print(collector.DescribeRemotePlugins(cfg))
		return nil
	case "mode":
		fs := flag.NewFlagSet("plugins mode", flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do config.json")
		allowRemote := fs.Bool("allow-remote", false, "true remove o bloqueio local; false bloqueia e apaga plugins gerenciados (não atribui plugins no servidor)")
		_ = fs.Parse(rest)
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		cfg.BlockRemotePlugins = !*allowRemote
		cfg.AllowRemotePlugins = *allowRemote && len(cfg.ServerPlugins) > 0
		if cfg.ManagedPluginsDir == "" {
			cfg.ManagedPluginsDir = collector.DefaultManagedPluginsDir(*cfgPath)
		}
		if cfg.BlockRemotePlugins {
			cfg.ServerPlugins = nil
			_ = collector.ReconcileRemotePluginFiles(cfg, cfg.ManagedPluginsDir)
		}
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		if *allowRemote {
			fmt.Printf("Bloqueio local removido em %s; somente plugins atribuídos e entregues pela política assinada do servidor poderão executar.\n", *cfgPath)
		} else {
			fmt.Printf("Bloqueio local de plugins remotos ativado em %s; arquivos gerenciados locais removidos.\n", *cfgPath)
		}
		return nil
	default:
		return fmt.Errorf("ação desconhecida '%s': use list ou mode", action)
	}
}

func cmdSNMP(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("use: synapse-agent snmp <list|add|remove> [flags]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch action {
	case "list":
		fs := flag.NewFlagSet("snmp list", flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do config.json")
		_ = fs.Parse(rest)
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		fmt.Printf("Alvos SNMP locais (%d):\n", len(cfg.LocalSNMPTargets))
		for _, t := range cfg.LocalSNMPTargets {
			fmt.Printf("  - %s | %s:%d | %s | extra_oids=%d | mib_oids=%d\n", t.Name, t.Host, t.Port, t.Version, len(t.ExtraOIDs), len(t.MIBOIDs))
		}
		fmt.Printf("Alvos SNMP recebidos do servidor (%d):\n", len(cfg.ServerSNMPTargets))
		for _, t := range cfg.ServerSNMPTargets {
			fmt.Printf("  - %s | %s:%d | %s | extra_oids=%d | mib_oids=%d\n", t.Name, t.Host, t.Port, t.Version, len(t.ExtraOIDs), len(t.MIBOIDs))
		}
		return nil

	case "test":
		fs := flag.NewFlagSet("snmp test", flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do config.json do agente pareado")
		name := fs.String("name", "Teste temporário", "Rótulo apenas para este teste")
		host := fs.String("host", "", "IP ou hostname do equipamento SNMP")
		port := fs.Int("port", 161, "Porta UDP SNMP")
		version := fs.String("version", "v2c", "Versão SNMP: v1, v2c ou v3")
		community := fs.String("community", "", "Community SNMP (v1/v2c)")
		v3User := fs.String("v3-user", "", "Usuário SNMPv3")
		v3Level := fs.String("v3-level", "authPriv", "Nível SNMPv3")
		v3AuthProto := fs.String("v3-auth-proto", "SHA256", "Protocolo auth SNMPv3")
		v3AuthPass := fs.String("v3-auth-pass", "", "Senha auth SNMPv3")
		v3PrivProto := fs.String("v3-priv-proto", "AES", "Protocolo privacidade SNMPv3")
		v3PrivPass := fs.String("v3-priv-pass", "", "Senha privacidade SNMPv3")
		_ = fs.Parse(rest)
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		if !cfg.IsEnrolled() {
			return fmt.Errorf("teste SNMP autenticado exige agente pareado")
		}
		target, err := config.NormalizeSNMPTarget(config.SNMPTarget{
			Name: *name, Host: *host, Port: *port, Version: *version, Community: *community,
			V3Username: *v3User, V3SecurityLevel: *v3Level, V3AuthProtocol: *v3AuthProto,
			V3AuthPassword: *v3AuthPass, V3PrivProtocol: *v3PrivProto, V3PrivPassword: *v3PrivPass,
		})
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		results := collector.CollectSNMP(ctx, []config.SNMPTarget{target})
		if len(results) != 1 {
			return fmt.Errorf("coletor não retornou resultado de teste")
		}
		testID := fmt.Sprintf("snmp-test-%d", time.Now().UTC().UnixNano())
		payload := map[string]any{
			"snmp_test_only": true, "snmp_test_id": testID, "snmp_results": results,
			"agent_version": config.AgentVersion, "os": runtime.GOOS, "arch": runtime.GOARCH,
			"collected_at": time.Now().UTC().Format(time.RFC3339),
		}
		client, err := transport.NewClient(cfg)
		if err != nil {
			return err
		}
		if _, err := client.Ingest(ctx, cfg, payload); err != nil {
			return fmt.Errorf("resultado SNMP obtido, mas confirmação autenticada do servidor falhou: %w", err)
		}
		// Save only the replay-protection sequence advanced by the signed protocol;
		// the temporary target and its credentials are deliberately never saved.
		if err := config.Save(*cfgPath, cfg); err != nil {
			return fmt.Errorf("teste autenticado aceito, mas falhou ao salvar sequência anti-replay: %w", err)
		}
		fmt.Printf("Teste SNMP one-shot · %s (%s:%d, %s) · %s\n", target.Name, target.Host, target.Port, target.Version, results[0].Status)
		if results[0].Error != "" {
			fmt.Printf("Detalhe: %s\n", results[0].Error)
		} else {
			fmt.Printf("Conectividade: OK · sysName=%s · uptime=%ds · interfaces=%d\n", results[0].SysName, results[0].SysUptimeSeconds, len(results[0].Interfaces))
		}
		fmt.Println("Credenciais e alvo temporário não foram gravados; nenhuma amostra regular foi criada.")
		return nil

	case "add":
		fs := flag.NewFlagSet("snmp add", flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do config.json")
		name := fs.String("name", "", "Nome identificador do equipamento (ex.: Switch Core)")
		host := fs.String("host", "", "IP ou hostname do equipamento SNMP")
		port := fs.Int("port", 161, "Porta UDP SNMP")
		version := fs.String("version", "v2c", "Versão SNMP: v1, v2c ou v3")
		community := fs.String("community", "", "Comunidade SNMP (para v1/v2c)")
		v3User := fs.String("v3-user", "", "Usuário SNMP v3")
		v3Level := fs.String("v3-level", "authPriv", "Nível de segurança v3: noAuthNoPriv, authNoPriv, authPriv")
		v3AuthProto := fs.String("v3-auth-proto", "SHA256", "Protocolo auth v3: MD5, SHA, SHA256, SHA512")
		v3AuthPass := fs.String("v3-auth-pass", "", "Senha de autenticação SNMP v3")
		v3PrivProto := fs.String("v3-priv-proto", "AES", "Protocolo privacidade v3: DES, AES, AES192, AES256")
		v3PrivPass := fs.String("v3-priv-pass", "", "Senha de privacidade SNMP v3")
		oidSpec := fs.String("oids", "", "OIDs extras opcionais no formato nome=oid,nome2=oid2")
		enableLocal := fs.Bool("allow-local-snmp", true, "Habilitar uso de alvos SNMP locais além dos configurados na web do servidor")
		_ = fs.Parse(rest)

		extra := make(map[string]string)
		for _, part := range strings.Split(*oidSpec, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			if len(kv) == 2 && strings.TrimSpace(kv[0]) != "" && strings.TrimSpace(kv[1]) != "" {
				extra[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
			}
		}

		target, err := config.NormalizeSNMPTarget(config.SNMPTarget{
			Name:            *name,
			Host:            *host,
			Port:            *port,
			Version:         *version,
			Community:       *community,
			V3Username:      *v3User,
			V3SecurityLevel: *v3Level,
			V3AuthProtocol:  *v3AuthProto,
			V3AuthPassword:  *v3AuthPass,
			V3PrivProtocol:  *v3PrivProto,
			V3PrivPassword:  *v3PrivPass,
			ExtraOIDs:       extra,
		})
		if err != nil {
			return err
		}

		cfg, err := config.Load(*cfgPath)
		if err != nil {
			if os.IsNotExist(err) {
				cfg = &config.Config{IntervalSeconds: config.DefaultIntervalSeconds}
			} else {
				return err
			}
		}
		updated := false
		for i, existing := range cfg.LocalSNMPTargets {
			if strings.EqualFold(existing.Name, target.Name) {
				cfg.LocalSNMPTargets[i] = target
				updated = true
				break
			}
		}
		if !updated {
			cfg.LocalSNMPTargets = append(cfg.LocalSNMPTargets, target)
		}
		if *enableLocal {
			cfg.AllowLocalSNMP = true
		}
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("Alvo SNMP local '%s' (%s:%d, %s) salvo em %s.\n", target.Name, target.Host, target.Port, target.Version, *cfgPath)
		fmt.Printf("Dica: para gestão centralizada e auditoria completa, prefira cadastrar máquinas SNMP pela interface web do Synapse Admin.\n")
		return nil

	case "remove":
		fs := flag.NewFlagSet("snmp remove", flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do config.json")
		name := fs.String("name", "", "Nome do alvo SNMP local a remover")
		_ = fs.Parse(rest)
		if strings.TrimSpace(*name) == "" {
			return fmt.Errorf("--name é obrigatório")
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		filtered := make([]config.SNMPTarget, 0, len(cfg.LocalSNMPTargets))
		removed := false
		for _, t := range cfg.LocalSNMPTargets {
			if strings.EqualFold(t.Name, strings.TrimSpace(*name)) {
				removed = true
				continue
			}
			filtered = append(filtered, t)
		}
		if !removed {
			return fmt.Errorf("alvo SNMP local '%s' não encontrado", *name)
		}
		cfg.LocalSNMPTargets = filtered
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("Alvo SNMP local '%s' removido.\n", *name)
		return nil

	default:
		return fmt.Errorf("ação SNMP inválida '%s': use list, add ou remove", action)
	}
}

func cmdServiceControl(action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do arquivo config.json")
	_ = fs.Parse(args)

	prg := &daemon.Program{ConfigPath: *cfgPath}
	svc, err := service.New(prg, daemon.ServiceConfig(*cfgPath))
	if err != nil {
		return err
	}
	if err := service.Control(svc, action); err != nil {
		// Renegociação/reinstalação: o serviço SynapseAgent já existe (Windows/SCM e
		// systemd recusam instalar duas vezes). A configuração nova já está em
		// disco e o serviço aponta para o mesmo binário/config, então seguimos.
		if action == "install" && isServiceAlreadyExists(err) {
			fmt.Println("Serviço nativo SynapseAgent já existe; mantido (nenhuma reinstalação necessária).")
		} else {
			return fmt.Errorf("falha ao executar '%s' no serviço nativo: %w", action, err)
		}
	} else {
		fmt.Printf("Serviço nativo SynapseAgent: ação '%s' executada com sucesso.\n", action)
	}
	if action == "install" {
		if err := daemon.HardenInstalledService(*cfgPath); err != nil {
			return fmt.Errorf("serviço instalado, mas a blindagem falhou: %w", err)
		}
		fmt.Println("Blindagem do serviço aplicada (Linux: unit systemd endurecido; Windows: DACL restrita, início atrasado e recuperação por falha).")
	}
	return nil
}
