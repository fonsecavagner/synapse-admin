// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package main

import (
	"errors"
	"fmt"
	"testing"
)

func TestIsServiceAlreadyExists(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{fmt.Errorf("service SynapseAgent already exists"), true},
		{fmt.Errorf("Unit SynapseAgent.service already exists."), true},
		{fmt.Errorf("serviço SynapseAgent já existe"), true},
		{errors.New("access denied"), false},
	}
	for _, c := range cases {
		if got := isServiceAlreadyExists(c.err); got != c.want {
			t.Fatalf("isServiceAlreadyExists(%v) = %v, quer %v", c.err, got, c.want)
		}
	}
}
