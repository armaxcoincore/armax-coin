package wallet

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestValidateNewKeystorePassphrase covers the shared policy for passphrases of new keystores.
func TestValidateNewKeystorePassphrase(t *testing.T) {
	tests := []struct {
		name string
		pass string
		want error
	}{
		{"empty", "", ErrPassphraseTooShort},
		{"eleven characters", "abcdefghijk", ErrPassphraseTooShort},
		{"legacy default", GetLegacyDefaultPassphrase(), ErrLegacyPassphrase},
		{"twelve characters", "abcdefghijkl", nil},
		{"long", "DisposableTestPass#2026", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateNewKeystorePassphrase(tc.pass); !errors.Is(err, tc.want) {
				t.Fatalf("ValidateNewKeystorePassphrase() = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestNewKeystorePassphrasePolicy_SharedByWalletManagerAndMigration verifies that wallet
// creation, restore and passphrase migration all report the shared policy errors.
func TestNewKeystorePassphrasePolicy_SharedByWalletManagerAndMigration(t *testing.T) {
	wm := NewWalletManagerForDir(t.TempDir())
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
	missing := filepath.Join(t.TempDir(), "absent.json")

	for _, tc := range []struct {
		name string
		pass string
		want error
	}{
		{"short", "short-pass", ErrPassphraseTooShort},
		{"legacy", GetLegacyDefaultPassphrase(), ErrLegacyPassphrase},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := wm.Create("w", tc.pass); !errors.Is(err, tc.want) {
				t.Fatalf("Create error = %v, want %v", err, tc.want)
			}
			if _, _, err := wm.Restore("w", mnemonic, tc.pass); !errors.Is(err, tc.want) {
				t.Fatalf("Restore error = %v, want %v", err, tc.want)
			}
			// The policy is checked before the keystore is read, so a missing file is not reached.
			if _, err := MigrateKeystorePassphrase(missing, "old-passphrase", tc.pass); !errors.Is(err, tc.want) {
				t.Fatalf("MigrateKeystorePassphrase error = %v, want %v", err, tc.want)
			}
			if _, err := os.Stat(missing); !os.IsNotExist(err) {
				t.Fatalf("migration touched %s (stat err %v)", missing, err)
			}
		})
	}
}
