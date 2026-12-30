package wallet

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGenerateMnemonic_WordCountValidation(t *testing.T) {
	t.Run("default generates 24 valid words", func(t *testing.T) {
		m, err := GenerateMnemonic()
		if err != nil {
			t.Fatalf("GenerateMnemonic() failed: %v", err)
		}
		n, ok := ValidateMnemonic(m)
		if !ok || n != 24 {
			t.Fatalf("expected valid 24-word mnemonic, got count=%d ok=%v", n, ok)
		}
	})

	for _, want := range []int{12, 24} {
		t.Run("valid count", func(t *testing.T) {
			m, err := GenerateMnemonic(want)
			if err != nil {
				t.Fatalf("GenerateMnemonic(%d) failed: %v", want, err)
			}
			n, ok := ValidateMnemonic(m)
			if !ok || n != want {
				t.Fatalf("expected valid %d-word mnemonic, got count=%d ok=%v", want, n, ok)
			}
		})
	}

	for _, bad := range []int{-1, 0, 11, 15, 18, 25} {
		if m, err := GenerateMnemonic(bad); err == nil {
			t.Fatalf("GenerateMnemonic(%d) unexpectedly succeeded with %q", bad, m)
		}
	}

	if m, err := GenerateMnemonic(12, 24); err == nil {
		t.Fatalf("GenerateMnemonic(12, 24) unexpectedly succeeded with %q", m)
	}
}

func TestPickRandomWordIndices_BoundsAndUniqueness(t *testing.T) {
	checkRange := func(t *testing.T, label string, maxWord int, pick func() [3]int) {
		t.Helper()
		seen := make(map[[3]int]bool)
		for i := 0; i < 64; i++ {
			idx := pick()
			if idx[0] < 1 || idx[2] > maxWord {
				t.Fatalf("%s: out of bounds [1,%d]: %v", label, maxWord, idx)
			}
			if idx[0] >= idx[1] || idx[1] >= idx[2] {
				t.Fatalf("%s: not strictly ascending and unique: %v", label, idx)
			}
			seen[idx] = true
		}
		if len(seen) < 2 {
			t.Fatalf("%s: expected non-constant random selections, saw only %d distinct tuples", label, len(seen))
		}
	}

	checkRange(t, "default(24)", 24, func() [3]int { return PickRandomWordIndices() })
	checkRange(t, "explicit(24)", 24, func() [3]int { return PickRandomWordIndices(24) })
	checkRange(t, "explicit(12)", 12, func() [3]int { return PickRandomWordIndices(12) })
}

func TestVerifyMnemonicWords_12And24WordAndValidation(t *testing.T) {
	mnemonic12 := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	mnemonic24 := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

	if !VerifyMnemonicWords(mnemonic12, [3]int{1, 6, 12}, [3]string{"abandon", "ABANDON", "  about  "}) {
		t.Fatal("VerifyMnemonicWords rejected valid 12-word confirmation")
	}
	if !VerifyMnemonicWords(strings.ToUpper(mnemonic24), [3]int{1, 12, 24}, [3]string{"abandon", "abandon", "art"}) {
		t.Fatal("VerifyMnemonicWords rejected valid 24-word confirmation")
	}

	// Duplicate indices must be rejected even if the words match.
	if VerifyMnemonicWords(mnemonic12, [3]int{1, 1, 12}, [3]string{"abandon", "abandon", "about"}) {
		t.Fatal("VerifyMnemonicWords accepted duplicate indices on 12-word mnemonic")
	}
	if VerifyMnemonicWords(mnemonic24, [3]int{5, 12, 5}, [3]string{"abandon", "abandon", "abandon"}) {
		t.Fatal("VerifyMnemonicWords accepted duplicate indices on 24-word mnemonic")
	}

	// Out-of-range indices must be rejected.
	if VerifyMnemonicWords(mnemonic12, [3]int{1, 6, 13}, [3]string{"abandon", "abandon", "about"}) {
		t.Fatal("VerifyMnemonicWords accepted index 13 on 12-word mnemonic")
	}
	if VerifyMnemonicWords(mnemonic24, [3]int{0, 12, 24}, [3]string{"abandon", "abandon", "art"}) {
		t.Fatal("VerifyMnemonicWords accepted index 0")
	}
	if VerifyMnemonicWords(mnemonic24, [3]int{1, 12, 25}, [3]string{"abandon", "abandon", "art"}) {
		t.Fatal("VerifyMnemonicWords accepted index 25")
	}

	// Wrong answer must be rejected.
	if VerifyMnemonicWords(mnemonic12, [3]int{1, 6, 12}, [3]string{"abandon", "abandon", "art"}) {
		t.Fatal("VerifyMnemonicWords accepted wrong 12th word")
	}

	// Unsupported word count must be rejected.
	mnemonic15 := strings.Repeat("abandon ", 15)
	if VerifyMnemonicWords(mnemonic15, [3]int{1, 2, 3}, [3]string{"abandon", "abandon", "abandon"}) {
		t.Fatal("VerifyMnemonicWords accepted unsupported 15-word mnemonic")
	}
}

func TestGetDefaultWalletPathForNetwork_ReadOnlyAndScopedDir(t *testing.T) {
	t.Run("nonexistent base dir is not created", func(t *testing.T) {
		baseDir := filepath.Join(t.TempDir(), "does-not-exist-yet")
		t.Setenv("ARMX_DATA_DIR", baseDir)
		t.Setenv("ARMX_WALLET_FILE", "")
		ResetWalletPath()

		got := GetDefaultWalletPathForNetwork("testnet")
		want := filepath.Join(baseDir, "testnet", WalletFileName)
		if filepath.Clean(got) != filepath.Clean(want) {
			t.Fatalf("got %q, want %q", got, want)
		}
		if _, err := os.Stat(baseDir); !os.IsNotExist(err) {
			t.Fatalf("path lookup created base dir %q: stat err=%v", baseDir, err)
		}
	})

	t.Run("trailing separator does not double-nest network dir", func(t *testing.T) {
		scoped := filepath.Join(t.TempDir(), "testnet")
		t.Setenv("ARMX_DATA_DIR", scoped+string(filepath.Separator))
		t.Setenv("ARMX_WALLET_FILE", "")
		ResetWalletPath()

		got := GetDefaultWalletPathForNetwork("testnet")
		want := filepath.Join(scoped, WalletFileName)
		if filepath.Clean(got) != filepath.Clean(want) {
			t.Fatalf("got %q, want %q", got, want)
		}
		if _, err := os.Stat(scoped); !os.IsNotExist(err) {
			t.Fatalf("path lookup created scoped dir %q: stat err=%v", scoped, err)
		}
	})

	if runtime.GOOS == "windows" {
		t.Run("windows case-insensitive network dir match avoids double nesting", func(t *testing.T) {
			scoped := filepath.Join(t.TempDir(), "Testnet")
			t.Setenv("ARMX_DATA_DIR", scoped)
			t.Setenv("ARMX_WALLET_FILE", "")
			ResetWalletPath()

			got := GetDefaultWalletPathForNetwork("testnet")
			want := filepath.Join(scoped, WalletFileName)
			if filepath.Clean(got) != filepath.Clean(want) {
				t.Fatalf("got %q, want %q", got, want)
			}
			if _, err := os.Stat(scoped); !os.IsNotExist(err) {
				t.Fatalf("path lookup created scoped dir %q: stat err=%v", scoped, err)
			}
		})
	}

	t.Run("cwd fallback does not create network directory", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		t.Setenv("ARMX_DATA_DIR", "")
		t.Setenv("ARMX_WALLET_FILE", "")
		ResetWalletPath()

		got := GetDefaultWalletPathForNetwork("soak")
		want := filepath.Join("soak", WalletFileName)
		if filepath.Clean(got) != filepath.Clean(want) {
			t.Fatalf("got %q, want %q", got, want)
		}
		if _, err := os.Stat(filepath.Join(tmp, "soak")); !os.IsNotExist(err) {
			t.Fatalf("cwd fallback created soak dir: stat err=%v", err)
		}
	})
}

func TestWalletZeroize_ClearsSeedKeyAndMnemonic(t *testing.T) {
	var nilWallet *Wallet
	nilWallet.Zeroize()

	w, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet failed: %v", err)
	}
	if w.PrivateKey == nil || w.Mnemonic == "" || w.Seed32 == ([32]byte{}) {
		t.Fatal("expected initialized wallet to hold non-empty key, seed, and mnemonic")
	}

	w.Zeroize()
	if w.PrivateKey != nil {
		t.Fatal("Zeroize did not clear PrivateKey")
	}
	if w.Mnemonic != "" {
		t.Fatal("Zeroize did not clear Mnemonic")
	}
	if w.Seed32 != ([32]byte{}) {
		t.Fatalf("Zeroize did not zero Seed32: %x", w.Seed32)
	}
}
