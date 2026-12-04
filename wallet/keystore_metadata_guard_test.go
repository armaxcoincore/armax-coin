//go:build testhooks

package wallet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestDecryptKeystore_RejectsMissingAddressOrPubKey verifies that a keystore whose stored address
// or public key was blanked or removed is refused before the passphrase is tried, including when
// the network tag is also removed so the network of the keystore cannot be determined.
func TestDecryptKeystore_RejectsMissingAddressOrPubKey(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
	t.Cleanup(func() { core.SetNetworkForTesting(false) })

	srcPath, addr := writeTestnetKeystore(t)
	original, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("read keystore: %v", err)
	}

	// An untouched keystore still unlocks, so the guard does not affect valid keystores.
	w, err := DecryptAndLoadKeystore(networkGuardPass, srcPath)
	if err != nil || w.Address != addr {
		t.Fatalf("valid keystore unlock: wallet=%v err=%v", w, err)
	}
	w.Zeroize()

	tests := []struct {
		name    string
		network string
		edits   map[string]any // nil value deletes the field
		wantErr string
	}{
		{"blank address, public key and network on testnet", "testnet",
			map[string]any{"address": "", "public_key": "", "network": nil}, "missing stored address"},
		{"blank address, public key and network on mainnet", "mainnet",
			map[string]any{"address": "", "public_key": "", "network": nil}, "missing stored address"},
		{"blank address only", "testnet",
			map[string]any{"address": ""}, "missing stored address"},
		{"whitespace address", "testnet",
			map[string]any{"address": "   "}, "missing stored address"},
		{"removed address", "testnet",
			map[string]any{"address": nil}, "missing stored address"},
		{"blank public key only", "testnet",
			map[string]any{"public_key": ""}, "missing stored public key"},
		{"removed public key and network", "mainnet",
			map[string]any{"public_key": nil, "network": nil}, "missing stored public key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := core.SetNetwork(tc.network); err != nil {
				t.Fatalf("SetNetwork(%s): %v", tc.network, err)
			}
			path := filepath.Join(t.TempDir(), "tampered.json")
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatalf("write keystore copy: %v", err)
			}
			for field, value := range tc.edits {
				rewriteKeystoreField(t, path, field, value)
			}

			// The correct passphrase must not unlock the tampered keystore.
			if w, err := DecryptAndLoadKeystore(networkGuardPass, path); err == nil {
				w.Zeroize()
				t.Fatalf("tampered keystore unlocked on %s", tc.network)
			} else if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.wantErr)
			}
			// The refusal happens before decryption, so a wrong passphrase reports the same cause.
			if _, err := DecryptAndLoadKeystore("wrong-passphrase-xyz", path); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("wrong passphrase error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
