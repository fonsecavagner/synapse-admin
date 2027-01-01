// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

// Executor do Security Configuration Assessment (SCA).
//
// O servidor envia um catálogo declarativo (CIS Nível 1) na política cifrada.
// O agente NÃO recebe código: converte cada regra para um fluxo TSV sanitizado
// e alimenta o coletor somente leitura embutido no binário. O resultado vai no
// campo "sca" da telemetria, fora do limite de plugins locais.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"synapse-agent/internal/config"
)

const (
	scaMaxRules      = 600
	scaMaxListItems  = 64
	scaMaxFieldLen   = 300
	scaExecTimeout   = 150 * time.Second
	scaMaxOutputSize = 1 << 20 // 1 MiB de saída do coletor
)

// scaArgs é o formato de "args" de cada regra do catálogo.
type scaArgs struct {
	File     string              `json:"file"`
	Keys     map[string][]string `json:"keys"`
	Defaults map[string]string   `json:"defaults"`
	Values   []scaValueSpec      `json:"values"`
	Paths    []scaPathSpec       `json:"paths"`
	Dirs     []string            `json:"dirs"`
	Allow    []string            `json:"allow"`
	Services []string            `json:"services"`
}

type scaValueSpec struct {
	Key    string   `json:"key"`
	Op     string   `json:"op"`
	Value  string   `json:"value"`
	Expect []string `json:"expect"`
}

// scaMode aceita "640" ou ["000","640"] (primeiro valor usado no agente, restante mantido).
type scaMode string

func (m *scaMode) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*m = scaMode(one)
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*m = scaMode(strings.Join(many, "|"))
	return nil
}

type scaPathSpec struct {
	Path     string  `json:"path"`
	Mode     scaMode `json:"mode"`
	Owner    string  `json:"owner"`
	Optional bool    `json:"optional"`
}

// scaField remove qualquer caractere que possa quebrar o protocolo TSV ou as
// listas internas do coletor (TAB, CR, LF, 0x1c-0x1f e barra vertical).
func scaField(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' || (r >= 0x1c && r <= 0x1f) || r == '|' {
			b.WriteRune(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > scaMaxFieldLen {
		out = out[:scaMaxFieldLen]
	}
	return out
}

func scaAltList(vals []string) string {
	out := make([]string, 0, len(vals))
	for i, v := range vals {
		if i >= scaMaxListItems {
			break
		}
		if f := scaField(v); f != "" {
			out = append(out, f)
		}
	}
	return strings.Join(out, "|")
}

// buildSCAInput converte a política em TSV aceito pelo coletor embutido.
func buildSCAInput(policy config.SCAPolicy) (string, error) {
	if len(policy.Rules) == 0 {
		return "", fmt.Errorf("política SCA sem regras")
	}
	var b strings.Builder
	n := 0
	line := func(parts ...string) { b.WriteString(strings.Join(parts, "\t")); b.WriteByte('\n') }
	for _, rule := range policy.Rules {
		if n >= scaMaxRules {
			break
		}
		id, kind := scaField(rule.ID), scaField(rule.Kind)
		if id == "" || kind == "" {
			continue
		}
		var args scaArgs
		if len(rule.Args) > 0 {
			if err := json.Unmarshal(rule.Args, &args); err != nil {
				return "", fmt.Errorf("regra %s: args inválidos: %w", id, err)
			}
		}
		n++
		line("RULE", id, kind)
		if f := scaField(args.File); f != "" && strings.HasPrefix(f, "/") {
			line("FILE", f)
		}
		keys := make([]string, 0, len(args.Keys))
		for k := range args.Keys {
			keys = append(keys, k)
		}
		sortStrings(keys)
		for _, k := range keys {
			if exp := scaAltList(args.Keys[k]); exp != "" {
				line("KEY", scaField(k), exp)
			}
		}
		for k, v := range args.Defaults {
			if dv := scaAltList([]string{v}); dv != "" {
				line("DFLT", scaField(k), dv)
			}
		}
		switch kind {
		case "login_defs", "keyfile":
			for _, v := range args.Values {
				op := strings.ToLower(scaField(v.Op))
				switch op {
				case "ge", "le", "gt", "eq", "in":
				default:
					continue
				}
				line("VAL", op+":"+scaAltList([]string{v.Value}), scaField(v.Key))
			}
		case "sysctl":
			for _, v := range args.Values {
				if exp := scaAltList(v.Expect); exp != "" {
					line("VAL", scaField(v.Key), exp)
				}
			}
		case "web_config":
			// KEY/ DIR/ SVC são listas declarativas: o script só aceita
			// diretivas e raízes de configuração explicitamente allowlisted.
		}
		for _, ps := range args.Paths {
			path := scaField(ps.Path)
			if !strings.HasPrefix(path, "/") {
				continue
			}
			opt := ""
			if ps.Optional {
				opt = "opt"
			}
			line("PERM", scaAltList(strings.Split(string(ps.Mode), "|")), scaField(ps.Owner), path, opt)
		}
		for i, d := range args.Dirs {
			if i >= scaMaxListItems {
				break
			}
			if d = scaField(d); strings.HasPrefix(d, "/") {
				line("DIR", d)
			}
		}
		for i, a := range args.Allow {
			if i >= scaMaxListItems*2 {
				break
			}
			if a = scaField(a); a != "" {
				line("ALLOW", a)
			}
		}
		for i, s := range args.Services {
			if i >= scaMaxListItems {
				break
			}
			if s = scaField(s); s != "" {
				line("SVC", s)
			}
		}
		line("END")
	}
	return b.String(), nil
}

// scaProfiles normaliza a lista de perfis aplicados (máx. 10).
func scaProfiles(policy config.SCAPolicy) []string {
	out := make([]string, 0, len(policy.Profiles))
	for _, name := range policy.Profiles {
		if f := scaField(name); f != "" && len(out) < 10 {
			out = append(out, f)
		}
	}
	if len(out) == 0 && policy.Profile != "" {
		out = append(out, scaField(policy.Profile))
	}
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func scaSeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "crit":
		return 3
	case "warn":
		return 2
	case "unknown":
		return 1
	}
	return 0
}

func scaWorst(a, b string) string {
	if scaSeverityRank(a) >= scaSeverityRank(b) {
		return a
	}
	return b
}

// RunSCA executa o coletor embutido com a política informada (somente leitura).
func RunSCA(ctx context.Context, policy config.SCAPolicy) config.SCARun {
	started := time.Now()
	actualPlatform := currentSCAPlatform()
	run := config.SCARun{
		Profile:       scaField(policy.Profile),
		Profiles:      scaProfiles(policy),
		Platform:      actualPlatform,
		SupportsDelta: true,
		PolicyHash:    scaField(policy.RulesHash),
		EvaluatedAt:   started.UTC().Format(time.RFC3339),
		Overall:       "OK",
	}
	finish := func(err error) config.SCARun {
		if err != nil {
			run.Error = err.Error()
			if len(run.Error) > 300 {
				run.Error = run.Error[:300]
			}
		}
		run.DurationMs = time.Since(started).Milliseconds()
		return run
	}
	applicableRules, skippedProfiles, notApplicable := filterSCARulesForPlatform(policy, actualPlatform)
	run.NotApplicableProfiles = skippedProfiles
	if notApplicable {
		run.NotApplicable = true
		return finish(nil)
	}
	policy.Rules = applicableRules
	input, err := buildSCAInput(policy)
	if err != nil {
		run.Overall = "UNKNOWN"
		run.Results = scaAllUnknown(policy, "política inválida: "+err.Error())
		return finish(err)
	}
	dir, err := ensureEmbeddedScriptsDir()
	if err != nil {
		run.Overall = "UNKNOWN"
		run.Results = scaAllUnknown(policy, "não foi possível preparar o diretório temporário")
		return finish(fmt.Errorf("diretório temporário: %w", err))
	}
	defer os.RemoveAll(dir)
	scriptPath, err := stageEmbeddedScript(dir, embeddedScriptItem{Name: scaScriptName, Group: "sca", Content: scaScriptRaw}, 0o700)
	if err != nil {
		run.Overall = "UNKNOWN"
		run.Results = scaAllUnknown(policy, "não foi possível preparar o coletor")
		return finish(fmt.Errorf("preparar coletor: %w", err))
	}
	name, args, err := scaCommand(scriptPath)
	if err != nil {
		run.Overall = "UNKNOWN"
		run.Results = scaAllUnknown(policy, err.Error())
		return finish(err)
	}
	runCtx, cancel := context.WithTimeout(ctx, scaExecTimeout)
	defer cancel()
	cmd := execCommandContext(runCtx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	var stdout bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, max: scaMaxOutputSize}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, max: 8 << 10}
	runErr := cmd.Run()
	obs, results, done := parseSCAOutput(stdout.String())
	if runErr != nil {
		msg := "falha na execução do coletor SCA"
		if runCtx.Err() == context.DeadlineExceeded {
			msg = "coletor SCA excedeu o tempo limite de 150s"
		} else if e := strings.TrimSpace(stderr.String()); e != "" {
			msg += ": " + strings.SplitN(e, "\n", 2)[0]
		}
		run.Overall = "UNKNOWN"
		run.Results = scaAllUnknown(policy, msg)
		return finish(fmt.Errorf("%s", msg))
	}
	if done < 0 {
		run.Overall = "UNKNOWN"
		run.Results = scaAllUnknown(policy, "coletor SCA não concluiu a execução (sem DONE)")
		return finish(fmt.Errorf("saída do coletor incompleta"))
	}
	out := make([]config.SCAItemResult, 0, len(policy.Rules))
	for _, rule := range policy.Rules {
		title := scaField(rule.Title)
		if title == "" {
			title = scaField(rule.ID)
		}
		name := "SCA: " + title
		if len(name) > 150 {
			name = name[:150]
		}
		item := config.SCAItemResult{
			ID: scaField(rule.ID), Name: name, Severity: scaField(rule.Severity),
			Learnable: rule.Learnable, Remediation: scaField(rule.Remediation),
		}
		if policy.Learning && rule.Learnable {
			item.Observations = obs[scaField(rule.ID)]
		}
		r, ok := results[scaField(rule.ID)]
		switch {
		case !ok:
			item.Status = "UNKNOWN"
			item.Summary = "Regra não retornou resultado (critério indisponível neste host)"
		case r.status == "PASS":
			item.Status = "OK"
			item.Summary = r.detail
		case r.status == "FAIL":
			item.Status = "WARN"
			if strings.EqualFold(scaField(rule.OnFail), "CRIT") {
				item.Status = "CRIT"
			}
			item.Summary = r.detail
		default:
			item.Status = "UNKNOWN"
			item.Summary = r.detail
		}
		if item.Status == "OK" {
			item.Observations = nil
		}
		run.Overall = scaWorst(run.Overall, item.Status)
		out = append(out, item)
	}
	run.Results = out
	if len(out) == 0 {
		run.Error = "nenhuma regra avaliada"
		run.Overall = "UNKNOWN"
	}
	return finish(nil)
}

func scaAllUnknown(policy config.SCAPolicy, reason string) []config.SCAItemResult {
	out := make([]config.SCAItemResult, 0, len(policy.Rules))
	for _, rule := range policy.Rules {
		title := scaField(rule.Title)
		if title == "" {
			title = scaField(rule.ID)
		}
		out = append(out, config.SCAItemResult{ID: scaField(rule.ID), Name: "SCA: " + title, Status: "UNKNOWN", Summary: reason})
	}
	return out
}

type scaRuleResult struct {
	status string
	detail string
}

// parseSCAOutput lê OBS/RESULT/DONE. done=-1 quando DONE não aparece.
func parseSCAOutput(out string) (map[string][]string, map[string]scaRuleResult, int) {
	obs := map[string][]string{}
	results := map[string]scaRuleResult{}
	done := -1
	sc := bufio.NewScanner(io.LimitReader(strings.NewReader(out), scaMaxOutputSize))
	sc.Buffer(make([]byte, 64*1024), 256*1024)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		switch parts[0] {
		case "OBS":
			if len(parts) < 3 || len(obs[parts[1]]) >= 100 {
				continue
			}
			obs[parts[1]] = append(obs[parts[1]], scaField(parts[2]))
		case "RESULT":
			if len(parts) < 3 {
				continue
			}
			detail := ""
			if len(parts) > 3 {
				detail = scaField(strings.Join(parts[3:], " "))
			}
			st := strings.ToUpper(parts[2])
			if st != "PASS" && st != "FAIL" && st != "UNKNOWN" {
				st = "UNKNOWN"
			}
			results[parts[1]] = scaRuleResult{status: st, detail: detail}
		case "DONE":
			done = 0
		}
	}
	return obs, results, done
}

type limitedWriter struct {
	w   io.Writer
	max int
	n   int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n >= l.max {
		return len(p), nil
	}
	if l.n+len(p) > l.max {
		p = p[:l.max-l.n]
	}
	n, err := l.w.Write(p)
	l.n += n
	return len(p), err
}
