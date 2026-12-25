// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Defaults do log local do serviço (sem console: Windows SCM, systemd, launchd).
const (
	DefaultLogMaxBytes = int64(5 << 20) // 5 MiB por arquivo
	DefaultLogBackups  = 3              // agent.log.1 .. agent.log.3
)

// LogPathFor devolve o arquivo de log ao lado do config.json (ex.:
// C:\ProgramData\SynapseAgent\agent.log, /etc/synapse-agent/agent.log).
func LogPathFor(configPath string) string {
	dir := filepath.Dir(configPath)
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	return filepath.Join(dir, "agent.log")
}

// RotatingFile grava em “path“ com permissão 0600 e, ao atingir “maxBytes“,
// rotaciona: agent.log → agent.log.1 → … → agent.log.N (o mais antigo é descartado).
// Fecha antes de renomear, o que funciona também no Windows (rename de arquivo aberto falha).
type RotatingFile struct {
	mu      sync.Mutex
	path    string
	max     int64
	backups int
	file    *os.File
	size    int64
}

// OpenRotatingFile abre (ou cria) o arquivo e posiciona no fim para anexar.
func OpenRotatingFile(path string, maxBytes int64, backups int) (*RotatingFile, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultLogMaxBytes
	}
	if backups < 0 {
		backups = 0
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &RotatingFile{path: path, max: maxBytes, backups: backups, file: f, size: info.Size()}, nil
}

// Write anexa “p“ rotacionando antes, se necessário.
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return 0, os.ErrClosed
	}
	if r.max > 0 && r.size+int64(len(p)) > r.max {
		if err := r.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := r.file.Write(p)
	r.size += int64(n)
	return n, err
}

// Close fecha o arquivo.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	return err
}

func (r *RotatingFile) rotateLocked() error {
	if err := r.file.Close(); err != nil {
		r.file = nil
		return err
	}
	r.file = nil
	if r.backups <= 0 {
		if err := os.Remove(r.path); err != nil && !os.IsNotExist(err) {
			return r.reopen()
		}
		return r.reopen()
	}
	oldest := fmt.Sprintf("%s.%d", r.path, r.backups)
	_ = os.Remove(oldest)
	for i := r.backups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", r.path, i)
		dst := fmt.Sprintf("%s.%d", r.path, i+1)
		_ = os.Remove(dst) // Windows não sobrescreve em Rename
		if err := os.Rename(src, dst); err != nil && !os.IsNotExist(err) {
			return r.reopen()
		}
	}
	_ = os.Remove(r.path + ".1")
	if err := os.Rename(r.path, r.path+".1"); err != nil && !os.IsNotExist(err) {
		return r.reopen()
	}
	return r.reopen()
}

func (r *RotatingFile) reopen() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		r.file = nil
		return err
	}
	r.file = f
	r.size = 0
	return nil
}
