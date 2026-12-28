//go:build testhooks

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/wallet"
)

func TestLoadDaemonMinerAddressFromKeystore(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}

	dir := t.TempDir()
	w, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	defer w.Zeroize()

	validPath := filepath.Join(dir, "valid_wallet.json")
	if err := wallet.EncryptAndSaveKeystore(w, "StrongTestPass!2026", validPath); err != nil {
		t.Fatalf("EncryptAndSaveKeystore: %v", err)
	}

	gotAddr, err := loadDaemonMinerAddressFromKeystore(validPath)
	if err != nil {
		t.Fatalf("expected valid keystore to load cleanly, got err=%v", err)
	}
	if gotAddr != w.Address {
		t.Fatalf("loaded address mismatch: got %q, want %q", gotAddr, w.Address)
	}

	t.Run("oversized file is rejected", func(t *testing.T) {
		bigPath := filepath.Join(dir, "oversized.json")
		if err := os.WriteFile(bigPath, bytes.Repeat([]byte(" "), wallet.MaxKeystoreFileSize+64), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDaemonMinerAddressFromKeystore(bigPath); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected size-limit error, got %v", err)
		}
	})

	rawValid, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatal(err)
	}
	var baseKS wallet.KeystoreFile
	if err := json.Unmarshal(rawValid, &baseKS); err != nil {
		t.Fatal(err)
	}

	writeKS := func(name string, ks wallet.KeystoreFile) string {
		p := filepath.Join(dir, name)
		data, err := json.Marshal(ks)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("foreign network keystore is rejected", func(t *testing.T) {
		ks := baseKS
		ks.Network = core.MainnetProfile.NetworkID
		if _, err := loadDaemonMinerAddressFromKeystore(writeKS("foreign.json", ks)); err == nil {
			t.Fatal("expected foreign-network keystore to be rejected")
		}
	})

	t.Run("v2 keystore missing public key is rejected", func(t *testing.T) {
		ks := baseKS
		ks.Version = wallet.KeystoreVersionV2
		ks.PublicKey = ""
		if _, err := loadDaemonMinerAddressFromKeystore(writeKS("nopub.json", ks)); err == nil {
			t.Fatal("expected v2 keystore without public_key to be rejected")
		}
	})

	t.Run("mismatched public key and address is rejected", func(t *testing.T) {
		other, err := wallet.NewWallet()
		if err != nil {
			t.Fatal(err)
		}
		defer other.Zeroize()

		ks := baseKS
		ks.PublicKey = other.PublicKey
		if _, err := loadDaemonMinerAddressFromKeystore(writeKS("mismatch.json", ks)); err == nil {
			t.Fatal("expected mismatched public_key/address keystore to be rejected")
		}
	})

	t.Run("invalid address is rejected", func(t *testing.T) {
		ks := baseKS
		ks.Address = "not-a-valid-address"
		if _, err := loadDaemonMinerAddressFromKeystore(writeKS("badaddr.json", ks)); err == nil {
			t.Fatal("expected invalid address keystore to be rejected")
		}
	})
}
