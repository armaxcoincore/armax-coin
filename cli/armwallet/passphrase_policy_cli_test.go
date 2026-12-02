package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/wallet"
)

// TestArmwalletCreate_RejectsShortAndLegacyPassphrase verifies that -create, -restore and
// -restore-interactive refuse a passphrase shorter than the minimum or equal to the legacy
// default, exit non-zero, and write no keystore.
func TestArmwalletCreate_RejectsShortAndLegacyPassphrase(t *testing.T) {
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "armwallet")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build armwallet: %v\n%s", err, out)
	}

	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
	passphrases := []struct {
		name    string
		pass    string
		wantErr string
	}{
		{"short", "short-pass", "at least 12 characters"},
		{"legacy default", wallet.GetLegacyDefaultPassphrase(), "legacy default"},
	}
	modes := []struct {
		name  string
		args  []string
		stdin string
	}{
		{"create", []string{"-create"}, ""},
		{"restore", []string{"-restore", mnemonic}, ""},
		{"restore-interactive", []string{"-restore-interactive"}, mnemonic + "\n"},
	}

	for _, p := range passphrases {
		for _, m := range modes {
			t.Run(m.name+"/"+p.name, func(t *testing.T) {
				ksPath := filepath.Join(t.TempDir(), "wallet.json")
				cmd := exec.Command(bin, append(m.args, "-file", ksPath)...)
				cmd.Env = append(os.Environ(), PassphraseEnvVar+"="+p.pass)
				cmd.Stdin = strings.NewReader(m.stdin)
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("armwallet %s accepted a %s passphrase:\n%s", m.name, p.name, out)
				}
				if !strings.Contains(string(out), p.wantErr) {
					t.Fatalf("output does not contain %q:\n%s", p.wantErr, out)
				}
				if strings.Contains(string(out), "[OK]") {
					t.Fatalf("output reports success:\n%s", out)
				}
				if _, statErr := os.Stat(ksPath); !os.IsNotExist(statErr) {
					t.Fatalf("keystore was written despite the rejected passphrase (stat err %v)", statErr)
				}
			})
		}
	}
}
