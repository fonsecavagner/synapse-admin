// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type embeddedScriptItem struct {
	Name    string
	Group   string
	Content []byte
	SHA256  string
}

var (
	embeddedCacheMu       sync.Mutex
	embeddedCacheAt       time.Time
	embeddedCachedResults []PluginResult
	embeddedCacheInterval = 5 * time.Minute
	// Alguns scripts (ex.: antivírus/EDR via SecurityCenter2 + Get-MpComputerStatus no
	// PowerShell 5.1) levam alguns segundos na primeira chamada.
	embeddedScriptTimeout = 8 * time.Second
)

// ListEmbeddedPlatformScripts returns all embedded builtin scripts active for the current OS
// (platform-specific scripts + multiplatform common scripts).
func ListEmbeddedPlatformScripts() []embeddedScriptItem {
	items := make([]embeddedScriptItem, 0, 48)
	loadDir := func(efs embed.FS, dir, group string) {
		entries, err := fs.ReadDir(efs, dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			raw, rerr := fs.ReadFile(efs, dir+"/"+e.Name())
			if rerr != nil || len(raw) == 0 {
				continue
			}
			sum := sha256.Sum256(raw)
			items = append(items, embeddedScriptItem{
				Name:    e.Name(),
				Group:   group,
				Content: raw,
				SHA256:  hex.EncodeToString(sum[:]),
			})
		}
	}
	loadDir(embeddedPlatformChecksFS, embeddedPlatformDir, runtime.GOOS)
	loadDir(embeddedCommonChecksFS, "builtin_checks/common", "common")
	sort.Slice(items, func(i, j int) bool {
		if items[i].Group != items[j].Group {
			return items[i].Group < items[j].Group
		}
		return items[i].Name < items[j].Name
	})
	return items
}

func interpreterAvailableForExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".sh":
		if runtime.GOOS == "windows" {
			return false
		}
		_, err := exec.LookPath("sh")
		return err == nil
	case ".bash":
		if runtime.GOOS == "windows" {
			return false
		}
		_, err := exec.LookPath("bash")
		return err == nil
	case ".py":
		if runtime.GOOS == "windows" {
			_, err := exec.LookPath("python")
			if err == nil {
				return true
			}
			_, err3 := exec.LookPath("python3")
			return err3 == nil
		}
		_, err := exec.LookPath("python3")
		return err == nil
	case ".ps1":
		if runtime.GOOS == "windows" {
			_, err := exec.LookPath("powershell.exe")
			return err == nil
		}
		_, err := exec.LookPath("pwsh")
		return err == nil
	case ".vbs":
		if runtime.GOOS != "windows" {
			return false
		}
		_, err := exec.LookPath("cscript.exe")
		return err == nil
	case ".bat", ".cmd":
		if runtime.GOOS != "windows" {
			return false
		}
		_, err := exec.LookPath("cmd.exe")
		return err == nil
	default:
		return false
	}
}

func ensureEmbeddedScriptsDir() (string, error) {
	dir, err := os.MkdirTemp(os.TempDir(), "synapse-agent-builtin-checks-")
	if err != nil {
		return "", err
	}
	// MkdirTemp creates private directories, and explicitly enforce that invariant
	// even when the process has an unusual umask or platform defaults.
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.Remove(dir)
		return "", err
	}
	return dir, nil
}

func stageEmbeddedScript(dir string, sc embeddedScriptItem, mode os.FileMode) (string, error) {
	// Script names come from embedded assets, but validate them before joining so
	// this helper cannot be redirected outside its private staging directory.
	if sc.Name == "" || filepath.Base(sc.Name) != sc.Name || sc.Group == "" || filepath.Base(sc.Group) != sc.Group {
		return "", os.ErrInvalid
	}
	fullPath := filepath.Join(dir, sc.Group+"_"+sc.Name)
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	f, err := os.OpenFile(fullPath, flags, mode)
	if err != nil {
		return "", err
	}
	if _, err = f.Write(sc.Content); err != nil {
		_ = f.Close()
		_ = os.Remove(fullPath)
		return "", err
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(fullPath)
		return "", err
	}
	return fullPath, nil
}

// CollectEmbeddedPlatformChecks executes embedded OS-appropriate checks and multiplatform checks
// with bounded concurrency and 5-minute caching. Scripts whose target service/tool is absent on the
// host exit silently with empty output so dashboards only show real active checks.
func CollectEmbeddedPlatformChecks(ctx context.Context) []PluginResult {
	embeddedCacheMu.Lock()
	if !embeddedCacheAt.IsZero() && time.Since(embeddedCacheAt) < embeddedCacheInterval {
		out := append([]PluginResult(nil), embeddedCachedResults...)
		embeddedCacheMu.Unlock()
		return out
	}
	embeddedCacheMu.Unlock()

	scripts := ListEmbeddedPlatformScripts()
	if len(scripts) == 0 {
		return nil
	}
	workDir, err := ensureEmbeddedScriptsDir()
	if err != nil {
		return nil
	}
	defer os.RemoveAll(workDir)

	type job struct {
		item embeddedScriptItem
		path string
	}
	jobs := make([]job, 0, len(scripts))
	mode := os.FileMode(0o700)
	if runtime.GOOS == "windows" {
		mode = 0o600
	}
	for _, sc := range scripts {
		if !interpreterAvailableForExt(filepath.Ext(sc.Name)) {
			continue
		}
		fullPath, werr := stageEmbeddedScript(workDir, sc, mode)
		if werr != nil {
			continue
		}
		jobs = append(jobs, job{item: sc, path: fullPath})
	}

	workers := 4
	if len(jobs) < workers {
		workers = len(jobs)
	}
	if workers <= 0 {
		return nil
	}

	ch := make(chan job, len(jobs))
	for _, j := range jobs {
		ch <- j
	}
	close(ch)

	var (
		wg      sync.WaitGroup
		resMu   sync.Mutex
		results = make([]PluginResult, 0, 16)
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				if ctx.Err() != nil {
					return
				}
				rawOut, _ := runScriptWithTimeout(ctx, j.path, "auto", embeddedScriptTimeout)
				trimmed := strings.TrimSpace(rawOut)
				if trimmed == "" {
					continue
				}
				parsed := ParsePluginLocalOutput(trimmed, "Synapse: "+strings.TrimSuffix(j.item.Name, filepath.Ext(j.item.Name)), "builtin_synapse", "")
				if len(parsed) == 0 {
					continue
				}
				resMu.Lock()
				results = append(results, parsed...)
				resMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return results
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Name < results[j].Name
	})

	embeddedCacheMu.Lock()
	if ctx.Err() != nil {
		embeddedCacheMu.Unlock()
		return results
	}
	embeddedCacheAt = time.Now()
	embeddedCachedResults = append([]PluginResult(nil), results...)
	embeddedCacheMu.Unlock()

	return results
}
