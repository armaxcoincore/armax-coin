//go:build testhooks

package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestTesthooksExcludedFromProductionBuild verifies that SetTargetOverrideForTesting and SetNetworkForTesting
// are completely omitted from production builds compiled without the 'testhooks' build tag [L3-3].
func TestTesthooksExcludedFromProductionBuild(t *testing.T) {
	tempDir := t.TempDir()
	binPath := filepath.Join(tempDir, "armcoind_prod.exe")

	// Compile production binary WITHOUT -tags testhooks
	cmd := exec.Command("go", "build", "-o", binPath, "main.go")
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Production compilation failed: %v\nOutput: %s", err, string(out))
	}
	defer func() { _ = os.Remove(binPath) }()

	// Inspect compiled symbols using 'go tool nm'
	nmCmd := exec.Command("go", "tool", "nm", binPath)
	out, err := nmCmd.Output()
	if err != nil {
		t.Fatalf("go tool nm execution failed: %v", err)
	}

	symbols := string(out)
	if strings.Contains(symbols, "core.SetTargetOverrideForTesting") {
		t.Errorf("SECURITY LEAK: Production binary contains forbidden symbol 'core.SetTargetOverrideForTesting'!")
	}
	if strings.Contains(symbols, "core.SetNetworkForTesting") {
		t.Errorf("SECURITY LEAK: Production binary contains forbidden symbol 'core.SetNetworkForTesting'!")
	}
}

// TestLockNetworkForTesting_ResetsWave2Overrides verifies that LockNetworkForTesting clears the
// mempool binary fee, multisig, and treasury overrides on entry and again in t.Cleanup, so one
// test cannot leak Wave 2 activation settings into the next.
func TestLockNetworkForTesting_ResetsWave2Overrides(t *testing.T) {
	t.Run("leaky", func(t *testing.T) {
		LockNetworkForTesting(t)
		SetMempoolBinaryFeeActivationHeight(12345)
		SetMultisigActivationHeight(54321)
		SetTreasurySplitEndHeight(777)
		SetTreasuryAddress("leaked-treasury-address")
		if GetMultisigActivationHeight() != 54321 || GetTreasuryAddress() != "leaked-treasury-address" {
			t.Fatal("overrides were not applied")
		}
	})

	LockNetworkForTesting(t)
	if got := GetMempoolBinaryFeeActivationHeight(); got == 12345 {
		t.Fatalf("mempool binary fee override leaked: %d", got)
	}
	if got := GetMultisigActivationHeight(); got == 54321 {
		t.Fatalf("multisig activation override leaked: %d", got)
	}
	if got := GetTreasurySplitEndHeight(); got == 777 {
		t.Fatalf("treasury split end override leaked: %d", got)
	}
	if got := GetTreasuryAddress(); got == "leaked-treasury-address" {
		t.Fatalf("treasury address override leaked: %q", got)
	}
}
