//go:build testhooks

package wallet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"golang.org/x/crypto/argon2"
)

// rewriteKeystoreKDFField sets one field of crypto.kdf_params in a keystore JSON file.
func rewriteKeystoreKDFField(t *testing.T, path, field string, value any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read keystore: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse keystore: %v", err)
	}
	doc["crypto"].(map[string]any)["kdf_params"].(map[string]any)[field] = value
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatalf("write keystore: %v", err)
	}
}

// TestKeystoreV2_WrittenWithNetworkAndUnlocks verifies new keystores use version 2, name their
// network, and unlock with the right passphrase.
func TestKeystoreV2_WrittenWithNetworkAndUnlocks(t *testing.T) {
	core.LockNetworkForTesting(t)
	path, addr := writeTestnetKeystore(t)

	var ks KeystoreFile
	raw, _ := os.ReadFile(path)
	if err := json.Unmarshal(raw, &ks); err != nil {
		t.Fatalf("parse keystore: %v", err)
	}
	if ks.Version != KeystoreVersionV2 || ks.Network != core.NetworkID() {
		t.Fatalf("written keystore version=%d network=%q, want %d and %q", ks.Version, ks.Network, KeystoreVersionV2, core.NetworkID())
	}
	w, err := DecryptAndLoadKeystore(networkGuardPass, path)
	if err != nil || w.Address != addr {
		t.Fatalf("unlock: wallet=%v err=%v", w, err)
	}
	w.Zeroize()
}

// TestKeystoreV2_MetadataBoundByAAD verifies that editing any clear-text metadata field of a
// version 2 keystore makes the correct passphrase fail, including edits that the post-decryption
// checks alone would accept (address or public key letter case, a network alias, a downgrade to
// version 1).
func TestKeystoreV2_MetadataBoundByAAD(t *testing.T) {
	core.LockNetworkForTesting(t)
	srcPath, _ := writeTestnetKeystore(t)
	original, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("read keystore: %v", err)
	}
	var ks KeystoreFile
	if err := json.Unmarshal(original, &ks); err != nil {
		t.Fatalf("parse keystore: %v", err)
	}

	tests := []struct {
		name    string
		edit    func(t *testing.T, path string)
		wantErr string
	}{
		{"downgrade to version 1", func(t *testing.T, p string) { rewriteKeystoreField(t, p, "version", KeystoreVersionV1) }, "decryption failed"},
		{"network alias", func(t *testing.T, p string) { rewriteKeystoreField(t, p, "network", "testnet") }, "decryption failed"},
		{"network removed", func(t *testing.T, p string) { rewriteKeystoreField(t, p, "network", nil) }, "missing its network"},
		{"address upper case", func(t *testing.T, p string) { rewriteKeystoreField(t, p, "address", strings.ToUpper(ks.Address)) }, ""},
		{"public key upper case", func(t *testing.T, p string) { rewriteKeystoreField(t, p, "public_key", strings.ToUpper(ks.PublicKey)) }, "decryption failed"},
		{"kdf iterations", func(t *testing.T, p string) {
			rewriteKeystoreKDFField(t, p, "iterations", ks.Crypto.KDFParams.Iterations+1)
		}, "decryption failed"},
		{"kdf parallelism", func(t *testing.T, p string) {
			rewriteKeystoreKDFField(t, p, "parallelism", ks.Crypto.KDFParams.Parallelism+1)
		}, "decryption failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tampered.json")
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatalf("write keystore copy: %v", err)
			}
			tc.edit(t, path)
			w, err := DecryptAndLoadKeystore(networkGuardPass, path)
			if err == nil {
				w.Zeroize()
				t.Fatalf("edited keystore unlocked with the correct passphrase")
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// writeV1Keystore writes a version 1 keystore (no network tag, no associated data) the way
// earlier releases did, using small Argon2 parameters to keep the test fast.
func writeV1Keystore(t *testing.T, w *Wallet, passphrase, path string) {
	t.Helper()
	salt := bytes.Repeat([]byte{0x5a}, StandardSaltLen)
	const mem, iter, par = uint32(MinVerificationMemoryKiB), uint32(MinVerificationIterations), uint8(1)
	key := argon2.IDKey([]byte(passphrase), salt, iter, mem, par, GenArgonKeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("NewGCM: %v", err)
	}
	nonce := bytes.Repeat([]byte{0x01}, gcm.NonceSize())
	ks := KeystoreFile{
		Version:   KeystoreVersionV1,
		Address:   w.Address,
		PublicKey: w.PublicKey,
		Crypto: CryptoJSON{
			Cipher:     "aes-256-gcm",
			Ciphertext: hex.EncodeToString(gcm.Seal(nil, nonce, w.Seed32[:], nil)),
			Nonce:      hex.EncodeToString(nonce),
			KDF:        "argon2id",
			KDFParams:  KDFParams{Memory: mem, Iterations: iter, Parallelism: par, Salt: hex.EncodeToString(salt)},
		},
	}
	data, _ := json.MarshalIndent(ks, "", "  ")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write v1 keystore: %v", err)
	}
}

// TestKeystoreV1_StillUnlocksAndIsNotRewritten verifies that a version 1 keystore from an earlier
// release still unlocks and imports, and that unlocking leaves the file untouched (no automatic
// migration to version 2).
func TestKeystoreV1_StillUnlocksAndIsNotRewritten(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	w, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	defer w.Zeroize()
	path := filepath.Join(t.TempDir(), "v1.json")
	writeV1Keystore(t, w, networkGuardPass, path)
	before, _ := os.ReadFile(path)

	loaded, err := DecryptAndLoadKeystore(networkGuardPass, path)
	if err != nil || loaded.Address != w.Address {
		t.Fatalf("v1 unlock: wallet=%v err=%v", loaded, err)
	}
	loaded.Zeroize()
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatalf("unlocking a v1 keystore rewrote the file")
	}

	wm := NewWalletManagerForDir(t.TempDir())
	if _, err := wm.ImportKeystoreJSON("v1", before); err != nil {
		t.Fatalf("import v1 keystore: %v", err)
	}

	// Without associated data, an edited public key is caught by the post-decryption binding check.
	other, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	defer other.Zeroize()
	rewriteKeystoreField(t, path, "public_key", other.PublicKey)
	if _, err := DecryptAndLoadKeystore(networkGuardPass, path); err == nil || !strings.Contains(err.Error(), "stored public key does not match") {
		t.Fatalf("v1 tampered public key error = %v, want binding failure", err)
	}
}

// TestImportKeystoreJSON_RejectsV2WithoutNetwork verifies the import path applies the same version
// rules as unlocking.
func TestImportKeystoreJSON_RejectsV2WithoutNetwork(t *testing.T) {
	core.LockNetworkForTesting(t)
	path, _ := writeTestnetKeystore(t)
	rewriteKeystoreField(t, path, "network", nil)
	raw, _ := os.ReadFile(path)
	wm := NewWalletManagerForDir(t.TempDir())
	if _, err := wm.ImportKeystoreJSON("v2", raw); err == nil || !strings.Contains(err.Error(), "missing its network") {
		t.Fatalf("import error = %v, want missing network", err)
	}
}

// TestKeystoreAAD_EncodingVector pins the version 2 associated-data encoding, so a change to the
// field order or framing (which would make existing version 2 keystores unreadable) is caught.
func TestKeystoreAAD_EncodingVector(t *testing.T) {
	ks := KeystoreFile{
		Version:   KeystoreVersionV2,
		Address:   "armx1example",
		PublicKey: "abcdef",
		Network:   "ARMX-TESTNET-1",
		Crypto: CryptoJSON{
			Cipher:    "aes-256-gcm",
			KDF:       "argon2id",
			KDFParams: KDFParams{Memory: 65536, Iterations: 3, Parallelism: 2, Salt: "00112233445566778899aabbccddeeff"},
		},
	}
	aad := keystoreAAD(&ks)
	wantPrefix := "00000014" + hex.EncodeToString([]byte(keystoreAADDomain)) + "00000002" +
		"0000000e" + hex.EncodeToString([]byte("ARMX-TESTNET-1"))
	if got := hex.EncodeToString(aad); !strings.HasPrefix(got, wantPrefix) {
		t.Fatalf("AAD prefix = %s, want prefix %s", got, wantPrefix)
	}
	sum := sha256.Sum256(aad)
	// Independently derived from the encoding described in keystoreAAD.
	const wantSHA256 = "ae453854adfb141d7a8f84b32f7bbcacc4dfb939b34951dfbc4f22567253929d"
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		t.Fatalf("AAD sha256 = %s, want %s", got, wantSHA256)
	}
	// Ciphertext and nonce are not part of the associated data.
	ks.Crypto.Ciphertext, ks.Crypto.Nonce = "ff", "ee"
	if !bytes.Equal(aad, keystoreAAD(&ks)) {
		t.Fatalf("AAD depends on ciphertext or nonce")
	}
}
