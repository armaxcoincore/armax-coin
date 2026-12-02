package main

import (
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestResolveSeedPeers_NoSeedsKeepsExplicitPeers verifies that -noseeds drops only the
// configured/default seeds and never the peers given with -peers.
func TestResolveSeedPeers_NoSeedsKeepsExplicitPeers(t *testing.T) {
	seeds := []string{"seed1.example:19335", "seed2.example:19335"}
	explicit := []string{"127.0.0.1:29435"}

	tests := []struct {
		name       string
		configured []string
		cliPeers   []string
		noSeeds    bool
		want       []string
	}{
		{"defaults kept", seeds, nil, false, seeds},
		{"-peers replaces seeds", seeds, explicit, false, explicit},
		{"-noseeds alone drops seeds", seeds, nil, true, nil},
		{"-noseeds with -peers keeps -peers", seeds, explicit, true, explicit},
		{"-noseeds with no seeds and no peers", nil, nil, true, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveSeedPeers(tc.configured, tc.cliPeers, tc.noSeeds)
			if len(got) == 0 && len(tc.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("resolveSeedPeers(%v, %v, %v) = %v, want %v", tc.configured, tc.cliPeers, tc.noSeeds, got, tc.want)
			}
		})
	}
}

// TestDaemonVersionFlag verifies that armcoind returns correct release version
func TestDaemonVersionFlag(t *testing.T) {
	cmd := exec.Command("go", "run", "main.go", "-version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("armcoind -version failed: %v, output: %s", err, string(out))
	}

	outStr := strings.TrimSpace(string(out))
	expected := "armcoind v" + core.Version
	if !strings.Contains(outStr, expected) {
		t.Fatalf("Expected output to contain '%s', got: '%s'", expected, outStr)
	}
}
