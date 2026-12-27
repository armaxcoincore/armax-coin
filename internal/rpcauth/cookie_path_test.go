package rpcauth

import (
	"os"
	"path/filepath"
	"runtime"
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

// TestCookiePathIn_PrefersExplicitDataDir verifies that an explicit data directory takes precedence
// over ARMX_DATA_DIR with the same layout, and that an empty one falls back to it.
func TestCookiePathIn_PrefersExplicitDataDir(t *testing.T) {
	envDir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", envDir)
	nodeDir := filepath.Join(t.TempDir(), "node")
	cases := []struct{ dataDir, want string }{
		{nodeDir, filepath.Join(nodeDir, "testnet", "armax.cookie")},
		{filepath.Join(nodeDir, "testnet"), filepath.Join(nodeDir, "testnet", "armax.cookie")},
		{"", filepath.Join(envDir, "testnet", "armax.cookie")},
	}
	for _, tc := range cases {
		if got := CookiePathIn(tc.dataDir, "testnet"); got != tc.want {
			t.Errorf("CookiePathIn(%q) = %q, want %q", tc.dataDir, got, tc.want)
		}
	}
	if _, err := os.Stat(nodeDir); !os.IsNotExist(err) {
		t.Errorf("CookiePathIn created a directory: %v", err)
	}
}

func TestCookiePathReadOnly_DoesNotCreateDirAndHandlesCase(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "nested")
	t.Setenv("ARMX_DATA_DIR", dataDir)

	got := CookiePathReadOnly("testnet")
	want := filepath.Join(dataDir, "testnet", "armax.cookie")
	if got != want {
		t.Fatalf("CookiePathReadOnly = %q, want %q", got, want)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("CookiePathReadOnly must not create missing directory, stat err = %v", err)
	}

	if runtime.GOOS == "windows" {
		upperDir := filepath.Join(base, "TESTNET")
		t.Setenv("ARMX_DATA_DIR", upperDir)
		gotUpper := CookiePathReadOnly("testnet")
		wantUpper := filepath.Join(upperDir, "armax.cookie")
		if gotUpper != wantUpper {
			t.Fatalf("CookiePathReadOnly(windows %q) = %q, want %q", upperDir, gotUpper, wantUpper)
		}
	}
}
