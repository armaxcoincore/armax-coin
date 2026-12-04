//go:build testhooks

package main

import (
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// lockTestNetwork serializes a test that switches the global network profile and restores the
// default testnet profile when it ends. Call it once per test, before setTestNetwork.
func lockTestNetwork(t *testing.T) {
	t.Helper()
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
}

// setTestNetwork switches the active network profile; the test must hold lockTestNetwork.
func setTestNetwork(t *testing.T, name string) {
	t.Helper()
	if err := core.SetNetwork(name); err != nil {
		t.Fatalf("SetNetwork(%q): %v", name, err)
	}
}
