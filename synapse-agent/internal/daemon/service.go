package daemon

import (
	"context"
	"errors"
	"log"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/kardianos/service"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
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

// ServiceConfig builds the native OS service metadata.
func ServiceConfig(configPath string) *service.Config {
	args := []string{"run", "--config", configPath}
	return &service.Config{
		Name:        "SynapseAgent",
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

// RunOnce executes a single collection + encrypted push cycle and updates config.json atomically.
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

	payload := col.Collect(ctx, cfg, forceHardware)
	policy, err := client.Ingest(ctx, cfg, payload)
	if err != nil {
		if errors.Is(err, transport.ErrRevoked) {
			_ = config.Save(configPath, cfg)
			if logger != nil {
				logger.Printf("AVISO: chaves do agente revogadas pelo servidor (%s). Reemita o token no Synapse Admin e execute 'synapse-agent enroll'.", cfg.RevokedReason)
			}
		}
		return nil, err
	}

	// Apply server-pushed policy (including updated interval, monitored services/processes, SNMP targets and MIB OIDs).
	if policy != nil {
		if policy.Config.IntervalSeconds >= 15 && policy.Config.IntervalSeconds <= 3600 {
			cfg.IntervalSeconds = policy.Config.IntervalSeconds
		}
		cfg.MonitoredServices = policy.Config.MonitoredServices
		cfg.MonitoredProcesses = policy.Config.MonitoredProcesses
		cfg.SNMPEnabled = policy.Config.SNMPEnabled
		cfg.ServerSNMPTargets = policy.Config.SNMPTargets
		cfg.ServerPlugins = policy.Config.RemotePlugins
	}
	if saveErr := config.Save(configPath, cfg); saveErr != nil && logger != nil {
		logger.Printf("erro ao persistir configuração atualizada: %v", saveErr)
	}
	return policy, nil
}

func (p *Program) runLoop(ctx context.Context) {
	defer close(p.done)
	col := collector.New()
	firstRun := true

	for {
		interval := config.DefaultIntervalSeconds
		if cfg, err := config.Load(p.ConfigPath); err == nil && cfg.IntervalSeconds > 0 {
			interval = cfg.IntervalSeconds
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
		} else {
			firstRun = false
			if policy != nil {
				if policy.Config.IntervalSeconds > 0 {
					interval = policy.Config.IntervalSeconds
				}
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
