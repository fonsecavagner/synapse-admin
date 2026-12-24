// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
)

// cmdSCA expõe localmente os resultados da Avaliação de Segurança (SCA · CIS Nível 1).
//
// synapse-agent sca results  última execução enviada ao servidor
// synapse-agent sca rules    regras da política recebida do servidor
// synapse-agent sca run      executa o coletor embutido agora (somente leitura)
func cmdSCA(args []string) error {
	sub := "results"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		args = args[1:]
	}
	fs := flag.NewFlagSet("sca "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "Caminho do config.json")
	asJSON := fs.Bool("json", false, "Exibir em JSON")
	save := fs.Bool("save", false, "run: salvar o resultado como última execução")
	_ = fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	switch sub {
	case "rules":
		if cfg.SCA == nil {
			fmt.Println("Nenhuma política SCA recebida do servidor ainda. Ative o SCA no Synapse Admin (Monitoração > Agentes) e execute 'synapse-agent once'.")
			return nil
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(cfg.SCA)
		}
		fmt.Printf("Perfil: %s · regras: %d · frequência: %s\n", cfg.SCA.Profile, len(cfg.SCA.Rules), time.Duration(cfg.SCA.IntervalSeconds)*time.Second)
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tCIS\tSEVERIDADE\tAPRENDÍVEL\tTÍTULO")
		for _, r := range cfg.SCA.Rules {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.CIS, r.Severity, map[bool]string{true: "sim", false: "não"}[r.Learnable], r.Title)
		}
		return w.Flush()
	case "results":
		if cfg.SCALastRun == nil {
			fmt.Println("Ainda não há execução do SCA registrada. Execute 'synapse-agent sca run' para avaliar agora.")
			return nil
		}
		return printSCARun(cfg.SCALastRun, *asJSON)
	case "run":
		if cfg.SCA == nil || len(cfg.SCA.Rules) == 0 {
			return fmt.Errorf("nenhuma política SCA recebida do servidor; ative o SCA no Synapse Admin e execute 'synapse-agent once'")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		run := collector.RunSCA(ctx, *cfg.SCA)
		if *save {
			cfg.SCALastRun = &run
			if err := config.Save(*cfgPath, cfg); err != nil {
				return err
			}
		}
		if run.Error != "" {
			fmt.Fprintf(os.Stderr, "Aviso: %s\n", run.Error)
		}
		return printSCARun(&run, *asJSON)
	default:
		return fmt.Errorf("use: synapse-agent sca results|rules|run [--config PATH] [--json]")
	}
}

func printSCARun(run *config.SCARun, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(run)
	}
	fmt.Printf("Perfil: %s · avaliação: %s · estado geral: %s · duração: %d ms\n", run.Profile, run.EvaluatedAt, run.Overall, run.DurationMs)
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ESTADO\tID\tITEM\tDETALHE")
	for _, r := range run.Results {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.Status, r.ID, r.Name, r.Summary)
	}
	return w.Flush()
}
