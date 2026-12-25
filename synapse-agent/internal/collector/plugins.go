// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"synapse-agent/internal/config"
)

type cachedPluginOutput struct {
	ranAt   time.Time
	results []PluginResult
}

var (
	pluginCacheMu sync.Mutex
	pluginCache   = make(map[string]cachedPluginOutput)
)

const (
	maxPluginOutputBytes        = 1 << 20
	maxPluginsPerCycle          = 128
	maxPluginCacheEntries       = 256
	maxLocalPluginCycleDuration = 60 * time.Second
)

func pluginCountLimit(count int) (included int, omitted int) {
	if count <= maxPluginsPerCycle {
		return count, 0
	}
	return maxPluginsPerCycle, count - maxPluginsPerCycle
}

type limitedOutput struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	remaining := maxPluginOutputBytes - w.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = w.buf.Write(p[:remaining])
			w.truncated = true
		} else {
			_, _ = w.buf.Write(p)
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return n, nil
}

func (w *limitedOutput) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.buf.String()
	if w.truncated {
		out += "\n[saída truncada pelo limite de segurança de 1 MiB]"
	}
	return out
}

func writeManagedPlugin(dir, filename string, content []byte, mode os.FileMode) error {
	clean := sanitizePluginFilename(filename)
	if clean == "" || clean != filename {
		return fmt.Errorf("nome de arquivo de plugin inválido")
	}
	path := filepath.Join(dir, clean)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return fmt.Errorf("destino do plugin não pode ser link simbólico ou diretório")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".synapse-plugin-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, bytes.NewReader(content)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// CollectLocalPlugins runs executable scripts in pluginsDir with a strict timeout.
// Supports both full Local Check syntax:
//
//	<0|1|2|3|P> "Service Name" metric=value[unit];warn;crit;min;max|m2=v2 Summary text
//
// and simple 3-field syntax:
//
//	<0|1|2> <check_name> <summary text>
func CollectLocalPlugins(ctx context.Context, pluginsDir string) []PluginResult {
	entries, err := os.ReadDir(pluginsDir)
	if err != nil {
		return nil
	}
	candidates := make([]os.DirEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || (runtime.GOOS != "windows" && info.Mode()&0o111 == 0) {
			continue
		}
		candidates = append(candidates, entry)
	}
	included, omitted := pluginCountLimit(len(candidates))
	candidates = candidates[:included]
	cycleCtx, cancel := context.WithTimeout(ctx, maxLocalPluginCycleDuration)
	defer cancel()
	results := make([]PluginResult, 0)
	for index, entry := range candidates {
		if cycleCtx.Err() != nil {
			omitted += len(candidates) - index
			break
		}
		fullPath := filepath.Join(pluginsDir, entry.Name())
		out, err := runScriptWithTimeout(cycleCtx, fullPath, "auto", 10*time.Second)
		if err != nil {
			results = append(results, PluginResult{
				Name:    entry.Name(),
				Status:  "WARN",
				Summary: "falha na execução do plugin: " + err.Error(),
				Source:  "local",
			})
			continue
		}
		parsed := ParsePluginLocalOutput(out, entry.Name(), "local", "")
		results = append(results, parsed...)
	}
	if omitted > 0 {
		results = append(results, PluginResult{
			Name: "Plugins locais não executados", Status: "WARN",
			Summary: fmt.Sprintf("%d plugin(s) não executados: limite por ciclo ou orçamento total de 60 segundos atingido", omitted),
			Source:  "local",
		})
	}
	return results
}

// SyncAndCollectRemotePlugins reconciles the authenticated server policy, then executes active
// plugins locally under the agent service account. An empty or disabled policy prunes managed files.
func SyncAndCollectRemotePlugins(ctx context.Context, cfg *config.Config, managedDir string) []PluginResult {
	return syncRemotePlugins(ctx, cfg, managedDir, true)
}

// ReconcileRemotePluginFiles applies a newly authenticated policy without executing code.
// This lets disable/unassign/delete take effect as soon as the agent receives the next policy.
func ReconcileRemotePluginFiles(cfg *config.Config, managedDir string) []PluginResult {
	return syncRemotePlugins(context.Background(), cfg, managedDir, false)
}

func syncRemotePlugins(ctx context.Context, cfg *config.Config, managedDir string, execute bool) []PluginResult {
	if cfg == nil || strings.TrimSpace(managedDir) == "" {
		return nil
	}
	if !cfg.AllowRemotePlugins || cfg.BlockRemotePlugins || len(cfg.ServerPlugins) == 0 {
		prunePluginResultCache(nil)
		return pruneManagedPlugins(managedDir, nil)
	}
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		return nil
	}
	if dirInfo, err := os.Lstat(managedDir); err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return []PluginResult{{Name: "Remote plugins", Status: "CRIT", Summary: "diretório gerenciado inválido ou link simbólico", Source: "remote"}}
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(managedDir, 0o700)
	}

	expectedFiles := make(map[string]struct{})
	filenameHashes := make(map[string]string)
	results := make([]PluginResult, 0)
	activeCacheKeys := make(map[string]struct{}, len(cfg.ServerPlugins))

	for _, spec := range cfg.ServerPlugins {
		targetOS := strings.ToLower(strings.TrimSpace(spec.TargetOS))
		if targetOS != "" && targetOS != "any" && targetOS != runtime.GOOS {
			continue
		}
		fname := sanitizePluginFilename(spec.Filename)
		if fname == "" {
			continue
		}
		rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(spec.ContentB64))
		if err != nil || len(rawBytes) == 0 || len(rawBytes) > 512*1024 {
			results = append(results, PluginResult{
				Name:     spec.Name,
				Status:   "WARN",
				Summary:  "plugin remoto ignorado: conteúdo base64 inválido ou excede 512 KB",
				Source:   "remote",
				PluginID: spec.ID,
			})
			continue
		}
		sum := sha256.Sum256(rawBytes)
		gotHash := hex.EncodeToString(sum[:])
		wantHash := strings.ToLower(strings.TrimSpace(spec.SHA256))
		if wantHash == "" || gotHash != wantHash {
			results = append(results, PluginResult{
				Name:     spec.Name,
				Status:   "CRIT",
				Summary:  "plugin remoto bloqueado: falha na verificação de integridade SHA-256",
				Source:   "remote",
				PluginID: spec.ID,
			})
			continue
		}
		if previousHash, exists := filenameHashes[fname]; exists && previousHash != gotHash {
			results = append(results, PluginResult{
				Name: spec.Name, Status: "CRIT",
				Summary: "plugin remoto bloqueado: outro plugin usa o mesmo nome de arquivo com conteúdo diferente",
				Source:  "remote", PluginID: spec.ID,
			})
			continue
		}
		filenameHashes[fname] = gotHash

		fullPath := filepath.Join(managedDir, fname)

		// Rewrite only if missing or hash differs
		needWrite := true
		if info, lerr := os.Lstat(fullPath); lerr == nil && (info.Mode()&os.ModeSymlink != 0 || info.IsDir()) {
			results = append(results, PluginResult{Name: spec.Name, Status: "CRIT", Summary: "plugin remoto bloqueado: arquivo local inseguro no diretório gerenciado", Source: "remote", PluginID: spec.ID})
			continue
		}
		if curBytes, rerr := os.ReadFile(fullPath); rerr == nil {
			curSum := sha256.Sum256(curBytes)
			if hex.EncodeToString(curSum[:]) == gotHash {
				needWrite = false
			}
		}
		if needWrite {
			mode := os.FileMode(0o700)
			if runtime.GOOS == "windows" {
				mode = 0o600
			}
			if werr := writeManagedPlugin(managedDir, fname, rawBytes, mode); werr != nil {
				results = append(results, PluginResult{
					Name:     spec.Name,
					Status:   "WARN",
					Summary:  "falha ao gravar plugin remoto: " + werr.Error(),
					Source:   "remote",
					PluginID: spec.ID,
				})
				continue
			}
		}
		expectedFiles[fname] = struct{}{}
		cacheInterval := time.Duration(spec.IntervalSeconds) * time.Second
		if cacheInterval < 0 {
			cacheInterval = 0
		}
		cacheKey := "remote:" + spec.ID + ":" + gotHash
		if cacheInterval > 0 {
			activeCacheKeys[cacheKey] = struct{}{}
		}
		if !execute {
			continue
		}

		// Cache interval check (e.g., 300s for heavy plugins like updates or SMART)
		if cacheInterval > 0 {
			pluginCacheMu.Lock()
			entry, ok := pluginCache[cacheKey]
			pluginCacheMu.Unlock()
			if ok && time.Since(entry.ranAt) < cacheInterval {
				results = append(results, entry.results...)
				continue
			}
		}

		timeout := time.Duration(spec.TimeoutSeconds) * time.Second
		if timeout < 2*time.Second || timeout > 30*time.Second {
			timeout = 10 * time.Second
		}
		out, runErr := runScriptWithTimeout(ctx, fullPath, spec.Interpreter, timeout)
		var outResults []PluginResult
		if runErr != nil {
			outResults = []PluginResult{{
				Name:     spec.Name,
				Status:   "WARN",
				Summary:  "falha na execução do plugin remoto: " + runErr.Error(),
				Source:   "remote",
				PluginID: spec.ID,
			}}
		} else {
			outResults = ParsePluginLocalOutput(out, spec.Name, "remote", spec.ID)
			if len(outResults) == 0 {
				outResults = []PluginResult{{
					Name:     spec.Name,
					Status:   "OK",
					Summary:  "Executado sem saída de serviço",
					Source:   "remote",
					PluginID: spec.ID,
				}}
			}
		}
		if cacheInterval > 0 {
			pluginCacheMu.Lock()
			pluginCache[cacheKey] = cachedPluginOutput{ranAt: time.Now(), results: outResults}
			pluginCacheMu.Unlock()
		}
		results = append(results, outResults...)
	}

	prunePluginResultCache(activeCacheKeys)
	return append(results, pruneManagedPlugins(managedDir, expectedFiles)...)
}

func prunePluginResultCache(activeKeys map[string]struct{}) {
	pluginCacheMu.Lock()
	defer pluginCacheMu.Unlock()
	for key := range pluginCache {
		if _, active := activeKeys[key]; !active {
			delete(pluginCache, key)
		}
	}
	if len(pluginCache) <= maxPluginCacheEntries {
		return
	}
	type cacheEntry struct {
		key   string
		ranAt time.Time
	}
	entries := make([]cacheEntry, 0, len(pluginCache))
	for key, value := range pluginCache {
		entries = append(entries, cacheEntry{key: key, ranAt: value.ranAt})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ranAt.Equal(entries[j].ranAt) {
			return entries[i].key < entries[j].key
		}
		return entries[i].ranAt.Before(entries[j].ranAt)
	})
	for _, entry := range entries[:len(entries)-maxPluginCacheEntries] {
		delete(pluginCache, entry.key)
	}
}

func pruneManagedPlugins(managedDir string, keep map[string]struct{}) []PluginResult {
	info, err := os.Lstat(managedDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return []PluginResult{{Name: "Remote plugins", Status: "CRIT", Summary: "diretório gerenciado inválido; limpeza de plugins cancelada", Source: "remote"}}
	}
	entries, err := os.ReadDir(managedDir)
	if err != nil {
		return []PluginResult{{Name: "Remote plugins", Status: "WARN", Summary: "não foi possível listar o diretório para reconciliar plugins locais", Source: "remote"}}
	}
	var results []PluginResult
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if _, ok := keep[entry.Name()]; ok {
			continue
		}
		if err := os.Remove(filepath.Join(managedDir, entry.Name())); err != nil && !os.IsNotExist(err) {
			results = append(results, PluginResult{Name: entry.Name(), Status: "WARN", Summary: "não foi possível remover plugin revogado/desatribuído do diretório local: " + err.Error(), Source: "remote"})
		}
	}
	return results
}

func sanitizePluginFilename(raw string) string {
	base := filepath.Base(strings.TrimSpace(raw))
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\:*?"<>|`) {
		return ""
	}
	return base
}

func runScriptWithTimeout(ctx context.Context, fullPath, interpreter string, timeout time.Duration) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	interp := strings.ToLower(strings.TrimSpace(interpreter))
	ext := strings.ToLower(filepath.Ext(fullPath))
	var cmd *exec.Cmd

	switch {
	case interp == "powershell" || (interp == "auto" && ext == ".ps1"):
		psBin := "powershell.exe"
		if runtime.GOOS != "windows" {
			psBin = "pwsh"
		}
		cmd = exec.CommandContext(cctx, psBin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", fullPath)
	case interp == "vbs" || interp == "cscript" || (interp == "auto" && ext == ".vbs"):
		cmd = exec.CommandContext(cctx, "cscript.exe", "//Nologo", "//B", fullPath)
	case interp == "cmd" || (interp == "auto" && (ext == ".bat" || ext == ".cmd")):
		cmd = exec.CommandContext(cctx, "cmd.exe", "/C", fullPath)
	case interp == "python3" || interp == "python" || (interp == "auto" && ext == ".py"):
		pyBin := "python3"
		if runtime.GOOS == "windows" {
			pyBin = "python"
		}
		cmd = exec.CommandContext(cctx, pyBin, fullPath)
	case interp == "bash" || (interp == "auto" && ext == ".bash" && runtime.GOOS != "windows"):
		cmd = exec.CommandContext(cctx, "bash", fullPath)
	case interp == "sh" || (interp == "auto" && ext == ".sh" && runtime.GOOS != "windows"):
		cmd = exec.CommandContext(cctx, "sh", fullPath)
	default:
		cmd = exec.CommandContext(cctx, fullPath)
	}
	// CommandContext's default cancellation kills only the immediate child.
	// Platform helpers extend this to the process tree; WaitDelay bounds pipe waits.
	cmd.Cancel = func() error { return terminatePluginProcessTree(cmd) }
	cmd.WaitDelay = 2 * time.Second
	configurePluginProcess(cmd)
	output := &limitedOutput{}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		return output.String(), err
	}
	if err := attachPluginJob(cmd); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return output.String(), fmt.Errorf("plugin process containment unavailable: %w", err)
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	select {
	case err := <-wait:
		_ = terminatePluginProcessTree(cmd) // close the job even after normal exit
		return output.String(), err
	case <-cctx.Done():
		_ = terminatePluginProcessTree(cmd)
		err := <-wait
		if err == nil {
			err = cctx.Err()
		}
		return output.String(), err
	}
}

// ParsePluginLocalOutput parses standard Local Check lines (including quoted service names,
// pipe-separated perfdata with thresholds, and dynamic status "P") as well as legacy 3-part lines.
func ParsePluginLocalOutput(rawOutput, fallbackName, source, pluginID string) []PluginResult {
	results := make([]PluginResult, 0)
	currentSection := ""

	for _, rawLine := range strings.Split(rawOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "<<<") && strings.HasSuffix(line, ">>>") {
			currentSection = strings.Trim(line, "<>")
			continue
		}
		// Tokenize: <state> <"service name"|service_name> <perfdata|-> <summary...>
		stateTok, rest := splitFirstToken(line)
		upperState := strings.ToUpper(stateTok)
		isValidState := upperState == "0" || upperState == "1" || upperState == "2" || upperState == "3" ||
			upperState == "P" || upperState == "OK" || upperState == "WARN" || upperState == "CRIT" || upperState == "UNKNOWN"
		if !isValidState || rest == "" {
			continue
		}

		svcName, afterName := splitServiceName(rest)
		if svcName == "" {
			svcName = fallbackName
			if currentSection != "" {
				svcName = currentSection
			}
		}

		perfTok, summary := splitFirstToken(afterName)
		var metrics []PluginMetric
		if perfTok == "-" {
			// Standard local check with no metrics
		} else if strings.Contains(perfTok, "=") {
			metrics = parsePluginPerfdata(perfTok)
		} else {
			// Legacy 3-field format: "<0|1|2> <name> <summary>"
			if summary != "" {
				summary = perfTok + " " + summary
			} else {
				summary = perfTok
			}
		}

		status := "OK"
		switch upperState {
		case "0", "OK":
			status = "OK"
		case "1", "WARN":
			status = "WARN"
		case "2", "CRIT":
			status = "CRIT"
		case "3", "UNKNOWN":
			status = "UNKNOWN"
		case "P":
			status = evaluateDynamicPluginStatus(metrics)
		}

		results = append(results, PluginResult{
			Name:     svcName,
			Status:   status,
			Summary:  strings.TrimSpace(summary),
			Source:   source,
			PluginID: pluginID,
			Metrics:  metrics,
		})
	}
	return results
}

func splitFirstToken(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	for i, r := range s {
		if r == ' ' || r == '\t' {
			return s[:i], strings.TrimSpace(s[i+1:])
		}
	}
	return s, ""
}

func splitServiceName(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		end := strings.IndexByte(s[1:], q)
		if end >= 0 {
			name := strings.TrimSpace(s[1 : 1+end])
			rest := strings.TrimSpace(s[2+end:])
			return name, rest
		}
	}
	return splitFirstToken(s)
}

func parsePluginPerfdata(perfField string) []PluginMetric {
	parts := strings.Split(perfField, "|")
	out := make([]PluginMetric, 0, len(parts))
	for _, raw := range parts {
		raw = strings.TrimSpace(raw)
		eq := strings.IndexByte(raw, '=')
		if eq <= 0 {
			continue
		}
		mName := strings.TrimSpace(raw[:eq])
		rhs := strings.TrimSpace(raw[eq+1:])
		fields := strings.Split(rhs, ";")
		val, unit, ok := parseNumberWithUnit(fields[0])
		if !ok {
			continue
		}
		pm := PluginMetric{Name: mName, Value: val, Unit: unit}
		warnLower, critLower := false, false
		if len(fields) > 1 {
			pm.Warn, warnLower = parseOptionalThreshold(fields[1])
		}
		if len(fields) > 2 {
			pm.Crit, critLower = parseOptionalThreshold(fields[2])
		}
		if len(fields) > 3 {
			pm.Min = parseOptionalFloat(fields[3])
		}
		if len(fields) > 4 {
			pm.Max = parseOptionalFloat(fields[4])
		}
		pm.Dir = metricDirection(pm.Warn, pm.Crit, warnLower, critLower)
		out = append(out, pm)
	}
	return out
}

func parseNumberWithUnit(token string) (float64, string, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return 0, "", false
	}
	idx := 0
	for idx < len(token) {
		ch := token[idx]
		if (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '+' {
			idx++
		} else {
			break
		}
	}
	if idx == 0 {
		return 0, "", false
	}
	v, err := strconv.ParseFloat(token[:idx], 64)
	if err != nil {
		return 0, "", false
	}
	unit := strings.TrimSpace(token[idx:])
	return v, unit, true
}

func parseOptionalFloat(s string) *float64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	v, _, ok := parseNumberWithUnit(s)
	if !ok {
		return nil
	}
	return &v
}

// parseOptionalThreshold handles upper thresholds "80", ranges "lower:upper" ("10:80", upper bound
// extracted) and explicit LOWER thresholds written with a leading "~" ("~5" = alert when the value
// falls to 5 or below). The second return value reports whether the threshold is a lower bound.
func parseOptionalThreshold(s string) (*float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	lower := false
	if strings.HasPrefix(s, "~") {
		lower = true
		s = strings.TrimSpace(s[1:])
		if s == "" {
			return nil, false
		}
	}
	if colon := strings.LastIndexByte(s, ':'); colon >= 0 {
		upper := strings.TrimSpace(s[colon+1:])
		if upper == "" {
			return nil, false
		}
		return parseOptionalFloat(upper), lower
	}
	v := parseOptionalFloat(s)
	return v, lower && v != nil
}

// metricDirection resolves the direction of a metric's thresholds:
//   - an explicit "~" (lower bound) on warn or crit marks the metric as "min";
//   - otherwise, when both thresholds exist and crit < warn, it is a "min" metric
//     (classic performance-data convention, e.g. free space "20;10");
//   - in every other case it is a "max" metric (alert when the value is at/above).
func metricDirection(warn, crit *float64, warnLower, critLower bool) string {
	if warnLower || critLower {
		return MetricDirMin
	}
	if warn != nil && crit != nil && *crit < *warn {
		return MetricDirMin
	}
	return MetricDirMax
}

// metricEffectiveDirection returns the explicit direction of a metric or infers it.
func metricEffectiveDirection(m PluginMetric) string {
	switch strings.ToLower(strings.TrimSpace(m.Dir)) {
	case MetricDirMin, "lower", "<":
		return MetricDirMin
	case MetricDirMax, "upper", ">":
		return MetricDirMax
	}
	return metricDirection(m.Warn, m.Crit, false, false)
}

// thresholdBreached reports whether value violates limit in the given direction.
func thresholdBreached(value float64, limit *float64, dir string) bool {
	if limit == nil {
		return false
	}
	if dir == MetricDirMin {
		return value <= *limit
	}
	return value >= *limit
}

func evaluateDynamicPluginStatus(metrics []PluginMetric) string {
	status := "OK"
	for _, m := range metrics {
		dir := metricEffectiveDirection(m)
		if thresholdBreached(m.Value, m.Crit, dir) {
			return "CRIT"
		}
		if thresholdBreached(m.Value, m.Warn, dir) {
			status = "WARN"
		}
	}
	return status
}

// DefaultManagedPluginsDir resolves the sibling managed_plugins directory next to configPath.
func DefaultManagedPluginsDir(configPath string) string {
	dir := filepath.Dir(strings.TrimSpace(configPath))
	if dir == "" || dir == "." {
		return "managed_plugins"
	}
	return filepath.Join(dir, "managed_plugins")
}

// DescribeRemotePlugins formats a short CLI listing of synced server plugins.
func DescribeRemotePlugins(cfg *config.Config) string {
	var b strings.Builder
	mode := "DESABILITADO (somente coletores nativos)"
	if cfg.BlockRemotePlugins {
		mode = "BLOQUEADO LOCALMENTE (veto de emergência; arquivos gerenciados serão removidos)"
	} else if cfg.AllowRemotePlugins && len(cfg.ServerPlugins) > 0 {
		mode = "POLÍTICA ATRIBUÍDA PELO SERVIDOR; scripts executados localmente com os privilégios do serviço do agente (sem sandbox)"
	}
	fmt.Fprintf(&b, "Modo de plugins remotos: %s\n", mode)
	fmt.Fprintf(&b, "Plugins recebidos do servidor (%d):\n", len(cfg.ServerPlugins))
	for _, p := range cfg.ServerPlugins {
		fmt.Fprintf(&b, "  - %s | arquivo=%s | os=%s | intervalo=%ds | sha256=%.12s...\n",
			p.Name, p.Filename, p.TargetOS, p.IntervalSeconds, p.SHA256)
	}
	return b.String()
}
