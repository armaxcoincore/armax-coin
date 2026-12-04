//go:build !testhooks

package main

import "testing"

// lockTestNetwork skips tests that switch the global network profile: doing so safely needs the
// network test lock, which exists only in builds with the testhooks tag.
func lockTestNetwork(t *testing.T) {
	t.Helper()
	t.Skip("switching the network profile requires -tags testhooks")
}

func setTestNetwork(t *testing.T, name string) {
	t.Helper()
	t.Fatalf("setTestNetwork(%q) called without lockTestNetwork", name)
}
