package rpcauth

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCookiePath_NetworkScopedUnderDataDir pins the cookie location the daemon and every local
// client agree on: <ARMX_DATA_DIR>/<network>/armax.cookie, a data directory already named after the
// network used as is, and "mainnet" for an empty network name.
func TestCookiePath_NetworkScopedUnderDataDir(t *testing.T) {
	base := t.TempDir()
	cases := []struct {
		dataDir, netName, want string
	}{
		{base, "testnet", filepath.Join(base, "testnet", "armax.cookie")},
		{base, "regtest", filepath.Join(base, "regtest", "armax.cookie")},
		{base, "", filepath.Join(base, "mainnet", "armax.cookie")},
		{filepath.Join(base, "testnet"), "testnet", filepath.Join(base, "testnet", "armax.cookie")},
		{filepath.Join(base, "testnet"), "mainnet", filepath.Join(base, "testnet", "mainnet", "armax.cookie")},
	}
	for _, tc := range cases {
		t.Setenv("ARMX_DATA_DIR", tc.dataDir)
		got := CookiePath(tc.netName)
		if got != tc.want {
			t.Errorf("CookiePath(%q) with ARMX_DATA_DIR=%q = %q, want %q", tc.netName, tc.dataDir, got, tc.want)
			continue
		}
		if fi, err := os.Stat(filepath.Dir(got)); err != nil || !fi.IsDir() {
			t.Errorf("CookiePath(%q) did not create its directory: %v", tc.netName, err)
		}
	}

	// Without ARMX_DATA_DIR the path is relative to the working directory.
	t.Chdir(t.TempDir())
	t.Setenv("ARMX_DATA_DIR", "")
	if got, want := CookiePath("testnet"), filepath.Join("testnet", "armax.cookie"); got != want {
		t.Errorf("CookiePath without ARMX_DATA_DIR = %q, want %q", got, want)
	}
}
