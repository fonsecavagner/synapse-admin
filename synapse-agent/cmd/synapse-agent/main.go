package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kardianos/service"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
	"synapse-agent/internal/daemon"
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
	case "enroll":
		err = cmdEnroll(args)
	case "run":
		err = cmdRun(args)
	case "once":
		err = cmdOnce(args)
	case "status":
		err = cmdStatus(args)
	case "snmp":
		err = cmdSNMP(args)
	case "plugins":
		err = cmdPlugins(args)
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
  synapse-agent enroll --server URL --token TOKEN [--interval 30|60|120|180|300] [--ca-cert PEM] [--insecure] [--config PATH]
  synapse-agent once [--config PATH]
  synapse-agent run [--config PATH]
  synapse-agent status [--config PATH]
  synapse-agent snmp list [--config PATH]
	  synapse-agent snmp add --name NOME --host IP [--port 161] --version v1|v2c|v3 [...] [--config PATH]
	  synapse-agent snmp remove --name NOME [--config PATH]
	  synapse-agent plugins list [--config PATH]
	  synapse-agent plugins mode --allow-remote=true|false [--config PATH]
	  synapse-agent install-service [--config PATH]
  synapse-agent uninstall-service [--config PATH]
  synapse-agent start-service | stop-service [--config PATH]

Intervalos aceitos na instalação:
  30  = 30 segundos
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
	interval := fs.Int("interval", 0, "Intervalo de envio em segundos: 30, 60 (padrão), 120, 180 ou 300")
	caCert := fs.String("ca-cert", "", "Caminho opcional para certificado CA/autoassinado PEM")
	insecure := fs.Bool("insecure", false, "Ignorar verificação TLS (apenas testes/certificado autoassinado sem CA)")
	pluginsDir := fs.String("plugins-dir", "", "Diretório opcional de plugins locais executáveis")
	allowRemotePlugins := fs.Bool("allow-remote-plugins", false, "Autorizar execução de plugins assinados enviados pela web do servidor (opt-in)")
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
		fmt.Println("  1) 30 segundos")
		fmt.Println("  2) 1 minuto (padrão)")
		fmt.Println("  3) 2 minutos")
		fmt.Println("  4) 3 minutos")
		fmt.Println("  5) 5 minutos")
		fmt.Print("Opção [2]: ")
		line, _ := reader.ReadString('\n')
		choice := strings.TrimSpace(line)
		switch choice {
		case "1", "30":
			*interval = 30
		case "", "2", "60":
			*interval = 60
		case "3", "120":
			*interval = 120
		case "4", "180":
			*interval = 180
		case "5", "300":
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
		if existing, err := config.Load(*cfgPath); err == nil && existing != nil {
			localSNMP = existing.LocalSNMPTargets
			allowLocalSNMP = existing.AllowLocalSNMP
			prevAllowRemotePlugins = existing.AllowRemotePlugins
			if *pluginsDir == "" {
				*pluginsDir = existing.PluginsDir
			}
		}

		trimmedURL := strings.TrimRight(strings.TrimSpace(*serverURL), "/")
		lowerURL := strings.ToLower(trimmedURL)
		if strings.HasPrefix(lowerURL, "http://") && !strings.Contains(lowerURL, "127.0.0.1") && !strings.Contains(lowerURL, "localhost") {
			fmt.Fprintf(os.Stderr, "AVISO DE SEGURANÇA: usando HTTP sem TLS fora de loopback. Em produção, prefira https:// com --ca-cert.\n")
		}
		if *insecure {
			fmt.Fprintf(os.Stderr, "AVISO DE SEGURANÇA: --insecure desativa validação de certificado TLS. Prefira fornecer --ca-cert com o PEM do servidor.\n")
		}

		cfg := &config.Config{
			ServerURL:          trimmedURL,
			CACertPath:         strings.TrimSpace(*caCert),
			InsecureSkipVerify: *insecure,
			IntervalSeconds:    validInterval,
			AllowLocalSNMP:     allowLocalSNMP,
			LocalSNMPTargets:   localSNMP,
			PluginsDir:         strings.TrimSpace(*pluginsDir),
			AllowRemotePlugins: *allowRemotePlugins || prevAllowRemotePlugins,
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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

	logger := log.New(os.Stdout, "[synapse-agent] ", log.LstdFlags)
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
		allowRemote := fs.Bool("allow-remote", false, "true para autorizar execução de plugins assinados enviados pela web do servidor")
		_ = fs.Parse(rest)
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		cfg.AllowRemotePlugins = *allowRemote
		if cfg.ManagedPluginsDir == "" {
			cfg.ManagedPluginsDir = collector.DefaultManagedPluginsDir(*cfgPath)
		}
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		if *allowRemote {
			fmt.Printf("Plugins remotos HABILITADOS em %s (somente scripts assinados Ed25519 pelo servidor e validados por SHA-256 serão executados).\n", *cfgPath)
		} else {
			fmt.Printf("Plugins remotos DESABILITADOS em %s.\n", *cfgPath)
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
		return fmt.Errorf("falha ao executar '%s' no serviço nativo: %w", action, err)
	}
	fmt.Printf("Serviço nativo SynapseAgent: ação '%s' executada com sucesso.\n", action)
	return nil
}
