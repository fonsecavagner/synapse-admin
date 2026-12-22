#!/usr/bin/env bash
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Run available static and Go checks; optional absent tools are reported as SKIP.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
failed=0

run_check() {
  local label="$1"
  shift
  printf '\n==> %s\n' "$label"
  if "$@"; then
    printf 'PASS: %s\n' "$label"
  else
    local code=$?
    printf 'FAIL: %s (exit %s)\n' "$label" "$code" >&2
    failed=1
  fi
}

optional_check() {
  local tool="$1" label="$2"
  shift 2
  if command -v "$tool" >/dev/null 2>&1; then
    run_check "$label" "$@"
  else
    printf 'SKIP: %s (ferramenta opcional ausente: %s)\n' "$label" "$tool"
  fi
}

optional_check ruff 'ruff (F/B/S/PERF/PLW)' ruff check --select F,B,S,PERF,PLW .
optional_check shellcheck 'shellcheck' shellcheck run_https.sh scripts/*.sh synapse-agent/scripts/*.sh

if command -v gofmt >/dev/null 2>&1; then
  go_files=()
  while IFS= read -r file; do go_files+=("$file"); done < <(find synapse-agent -type f -name '*.go' -print)
  if ((${#go_files[@]})); then
    printf '\n==> gofmt -d\n'
    format_diff="$(gofmt -d "${go_files[@]}")" || { printf 'FAIL: gofmt -d (erro ao executar)\n' >&2; failed=1; format_diff='!execution-error'; }
    if [[ -z "$format_diff" ]]; then
      printf 'PASS: gofmt -d\n'
    elif [[ "$format_diff" == '!execution-error' ]]; then
      :
    else
      printf '%s\n' "$format_diff"
      printf 'FAIL: gofmt -d (há arquivos fora de formato)\n' >&2
      failed=1
    fi
  else
    printf 'SKIP: gofmt -d (nenhum arquivo Go encontrado)\n'
  fi
else
  printf 'SKIP: gofmt -d (ferramenta opcional ausente: gofmt)\n'
fi

if command -v go >/dev/null 2>&1 && [[ -f synapse-agent/go.mod ]]; then
  run_check 'go vet ./...' bash -c 'cd synapse-agent && go vet ./...'
  run_check 'go test -race ./...' bash -c 'cd synapse-agent && go test -race ./...'
else
  printf 'SKIP: go vet ./... (Go ou synapse-agent/go.mod ausente)\n'
  printf 'SKIP: go test -race ./... (Go ou synapse-agent/go.mod ausente)\n'
fi

if ((failed)); then
  printf '\nQuality checks failed.\n' >&2
  exit 1
fi
printf '\nAll available quality checks passed (SKIP means optional tool unavailable).\n'
