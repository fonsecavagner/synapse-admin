// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/kardianos/service"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
	"synapse-agent/internal/localresults"
	"synapse-agent/internal/spool"
	"synapse-agent/internal/transport"
)

// Program implements kardianos/service.Interface for native Linux/Windows/macOS execution.
type Program struct {
	ConfigPath string
	Logger     *log.Logger

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// ServiceName is the native service identifier on Linux, Windows, macOS and BSD.
const ServiceName = "SynapseAgent"

// ServiceConfig builds the native OS service metadata.
func ServiceConfig(configPath string) *service.Config {
	args := []string{"run", "--config", configPath}
	return &service.Config{
		Name:        ServiceName,
		DisplayName: "Synapse Admin Monitoring Agent",
		Description: "Agente de monitoramento push criptografado do Synapse Admin (sistema, hardware, serviços e SNMP).",
		Arguments:   args,
	}
}

func (p *Program) Start(_ service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.mu.Lock()
	p.cancel = cancel
	p.done = make(chan struct{})
	p.mu.Unlock()
	go p.runLoop(ctx)
	return nil
}

func (p *Program) Stop(_ service.Service) error {
	p.mu.Lock()
	cancel := p.cancel
	done := p.done
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(8 * time.Second):
		}
	}
	return nil
}

// RunOnce executes one monitoring collection + encrypted push cycle and applies the server policy.
func RunOnce(ctx context.Context, configPath string, col *collector.Collector, forceHardware bool, logger *log.Logger) (*transport.ServerPolicy, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	if !cfg.IsEnrolled() {
		if cfg.Revoked {
			return nil, transport.ErrRevoked
		}
		return nil, errors.New("agente não está pareado; execute 'synapse-agent enroll' primeiro")
	}
	client, err := transport.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.ManagedPluginsDir == "" {
		cfg.ManagedPluginsDir = collector.DefaultManagedPluginsDir(configPath)
	}
	queue, err := spool.New(configPath)
	if err != nil {
		return nil, err
	}
	maybeRunSCA(ctx, cfg, logger)
	maybeRunVuln(ctx, cfg, logger)
	payload := col.Collect(ctx, cfg, forceHardware)
	if err := localresults.Save(configPath, payload, cfg); err != nil && logger != nil {
		logger.Printf("AVISO: não foi possível salvar o relatório local dos checks: %v", err)
	}
	if _, err := queue.Enqueue(payload); err != nil {
		return nil, err
	}
	items, err := queue.PendingBatch(spool.DefaultBatchSize)
	if err != nil {
		return nil, err
	}
	if len(items) > 20 {
		items = items[:20]
	}
	var policy *transport.ServerPolicy
	var snmpTestRequest *transport.SNMPTestRequest
	for _, item := range items {
		// A server-side counter ahead of this agent (database restore, restored
		// config.json) rejects every push as replay. Fast-forward the local
		// sequence once per attempt and resend the same payload.
		var resyncs int
		for {
			policy, err = client.Ingest(ctx, cfg, item.Payload)
			if errors.Is(err, transport.ErrAlreadyApplied) {
				// Reenvio idempotente aceito: a telemetria já está no servidor.
				if saveErr := config.Save(configPath, cfg); saveErr != nil {
					return nil, saveErr
				}
				policy = nil
				err = nil
				break
			}
			if !errors.Is(err, transport.ErrSeqResync) {
				break
			}
			resyncs++
			if logger != nil {
				logger.Printf("AVISO: %v; novo contador local=%d", err, cfg.LastSeq)
			}
			if saveErr := config.Save(configPath, cfg); saveErr != nil {
				return nil, saveErr
			}
			if resyncs >= 3 {
				err = fmt.Errorf("sequência anti-replay não estabilizou após %d tentativas: %w", resyncs, err)
				break
			}
		}
		if err != nil {
			recordPushOutcome(cfg, err)
			_ = config.Save(configPath, cfg)
			if errors.Is(err, transport.ErrRevoked) && logger != nil {
				logger.Printf("AVISO: chaves do agente revogadas pelo servidor (%s). Reemita o token no Synapse Admin e execute 'synapse-agent enroll'.", cfg.RevokedReason)
			}
			return nil, err
		}
		recordPushOutcome(cfg, nil)
		if policy != nil {
			if policy.Config.SNMPTestRequest != nil {
				snmpTestRequest = policy.Config.SNMPTestRequest
			}
			if policy.Config.IntervalSeconds >= 60 && policy.Config.IntervalSeconds <= 3600 {
				cfg.IntervalSeconds = policy.Config.IntervalSeconds
			}
			cfg.MonitoredServices = policy.Config.MonitoredServices
			cfg.MonitoredProcesses = policy.Config.MonitoredProcesses
			cfg.SmartDevices = collector.NormalizeSmartDeviceIDs(policy.Config.SmartDevices)
			cfg.SNMPEnabled = policy.Config.SNMPEnabled
			cfg.ServerSNMPTargets = policy.Config.SNMPTargets
			cfg.DisabledPluginNames = append([]string(nil), policy.Config.DisabledPluginNames...)
			// The server policy is authoritative; stale local targets must not keep
			// querying devices removed from the centrally managed collector list.
			cfg.AllowLocalSNMP = false
			pluginReconcileResults := applyRemotePluginPolicy(cfg, policy.Config.RemotePlugins, cfg.ManagedPluginsDir)
			cfg.ServerRESTAPIChecks = policy.Config.RESTAPIChecks
			cfg.ServerNativeChecks = policy.Config.NativeChecks
			if applySCAPolicy(cfg, policy.Config.SCA) && logger != nil {
				if cfg.SCA != nil {
					logger.Printf("política SCA aplicada: perfil=%s regras=%d frequência=%s", cfg.SCA.Profile, len(cfg.SCA.Rules), scaInterval(cfg.SCA))
				} else {
					logger.Printf("SCA desligado pela política do servidor")
				}
			}
			if logger != nil {
				logger.Printf("política SNMP aplicada: habilitado=%t, alvos_centrais=%d", cfg.SNMPEnabled, len(cfg.ServerSNMPTargets))
			}
			for _, result := range pluginReconcileResults {
				if logger != nil {
					logger.Printf("reconciliação de plugin remoto: %s (%s)", result.Status, result.Summary)
				}
			}
		}
		if saveErr := config.Save(configPath, cfg); saveErr != nil {
			return nil, saveErr
		}
		if err := queue.Ack(item.Filename); err != nil {
			return nil, err
		}
		if policy != nil && policy.Config.AgentUpdate != nil {
			if updateErr := applyRequestedAgentUpdate(ctx, client, policy.Config.AgentUpdate, configPath); updateErr != nil && !errors.Is(updateErr, ErrUpdateScheduled) {
				if logger != nil {
					logger.Printf("atualização solicitada não foi aplicada; a identidade e config.json foram preservados: %v", updateErr)
				}
			}
		}
	}
	if snmpTestRequest != nil {
		if err := runSNMPTestRequest(ctx, client, cfg, snmpTestRequest, configPath); err != nil && logger != nil {
			logger.Printf("teste SNMP temporário não concluído (%s): %v", snmpTestRequest.ID, err)
		}
	}
	return policy, nil
}

// recordPushOutcome keeps the last accepted push time or the last rejection reason
// in config.json so "synapse-agent status" reflects real server communication.
func recordPushOutcome(cfg *config.Config, err error) {
	if cfg == nil {
		return
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		msg := err.Error()
		if len(msg) > 400 {
			msg = msg[:400]
		}
		cfg.LastError = msg
		cfg.LastErrorAt = stamp
		return
	}
	cfg.LastSuccessAt = stamp
	cfg.LastError = ""
	cfg.LastErrorAt = ""
}

func runSNMPTestRequest(ctx context.Context, client *transport.Client, cfg *config.Config, request *transport.SNMPTestRequest, configPath string) error {
	if request == nil || strings.TrimSpace(request.ID) == "" || len(request.ID) > 100 {
		return errors.New("pedido de teste SNMP inválido")
	}
	target, err := config.NormalizeSNMPTarget(request.Target)
	if err != nil {
		return errors.New("alvo SNMP temporário inválido")
	}
	testCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	results := collector.CollectSNMP(testCtx, []config.SNMPTarget{target})
	if len(results) != 1 {
		return errors.New("coletor SNMP não retornou resultado")
	}
	payload := map[string]any{
		"snmp_test_only":    true,
		"snmp_test_id":      request.ID,
		"snmp_test_success": strings.EqualFold(results[0].Status, "OK"),
		"agent_version":     config.AgentVersion,
		"os":                runtime.GOOS,
		"arch":              runtime.GOARCH,
		"collected_at":      time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := client.Ingest(testCtx, cfg, payload); err != nil {
		return errors.New("confirmação autenticada do teste SNMP não chegou ao servidor")
	}
	return config.Save(configPath, cfg)
}

// applyRemotePluginPolicy stores the latest authenticated policy and reconciles files without
// executing code. A local emergency veto overrides any assignment delivered by the server.
func applyRemotePluginPolicy(cfg *config.Config, plugins []config.RemotePluginSpec, managedDir string) []collector.PluginResult {
	if cfg == nil {
		return nil
	}
	cfg.ServerPlugins = plugins
	cfg.AllowRemotePlugins = len(plugins) > 0 && !cfg.BlockRemotePlugins
	if cfg.BlockRemotePlugins {
		cfg.ServerPlugins = nil
	}
	return collector.ReconcileRemotePluginFiles(cfg, managedDir)
}

func (p *Program) runLoop(ctx context.Context) {
	defer close(p.done)
	col := collector.New()
	firstRun := true

	for {
		interval := config.DefaultIntervalSeconds
		if cfg, err := config.Load(p.ConfigPath); err == nil {
			interval = safePolicyInterval(cfg.IntervalSeconds)
		}

		policy, err := RunOnce(ctx, p.ConfigPath, col, firstRun, p.Logger)
		if err != nil {
			if p.Logger != nil {
				p.Logger.Printf("ciclo de telemetria falhou: %v", err)
			}
			if errors.Is(err, transport.ErrRevoked) {
				// Back off while waiting for administrator to re-enroll this host.
				interval = 300
			}
			var skew *transport.ClockSkewError
			if errors.As(err, &skew) {
				// The server rejects every push until the host clock is fixed;
				// retry every two minutes so recovery is automatic.
				interval = 120
			}
		} else {
			firstRun = false
			if policy != nil {
				interval = safePolicyInterval(policy.Config.IntervalSeconds)
				if p.Logger != nil {
					p.Logger.Printf("telemetria aceita (status=%s, proximo_envio=%ds)", policy.OverallStatus, interval)
				}
			}
		}

		delay := nextCycleDelay(time.Duration(interval)*time.Second, 10*time.Second, rand.Int64N)
		if p.Logger != nil {
			p.Logger.Printf("próxima coleta em %s (jitter aleatório incluído)", delay.Round(time.Millisecond))
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// nextCycleDelay staggers agents installed or enrolled at the same time.
// A zero jitter preserves the configured base interval exactly.
func nextCycleDelay(interval, maxJitter time.Duration, draw func(int64) int64) time.Duration {
	if interval < 0 {
		interval = 0
	}
	if maxJitter <= 0 || draw == nil {
		return interval
	}
	maxMillis := int64(maxJitter/time.Millisecond) + 1
	jitterMillis := draw(maxMillis)
	if jitterMillis < 0 || jitterMillis >= maxMillis {
		jitterMillis = 0
	}
	return interval + time.Duration(jitterMillis)*time.Millisecond
}

// safePolicyInterval bounds both persisted and server-provided values to a safe cadence.
func safePolicyInterval(seconds int) int {
	if seconds < 60 || seconds > 3600 {
		return config.DefaultIntervalSeconds
	}
	return seconds
}
