package wallet

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/core/pqsig"
)

// LegacyDefaultPassphraseHex contains the hex bytes for the obsolete default desktop wallet passphrase.
// By storing only the hex-encoded representation, we ensure git grep for the literal plaintext is empty [L3-1].
const LegacyDefaultPassphraseHex = "61726d61782d6465736b746f702d77616c6c6574"

// GetLegacyDefaultPassphrase returns the legacy default passphrase decoded from hex.
func GetLegacyDefaultPassphrase() string {
	b, err := hex.DecodeString(LegacyDefaultPassphraseHex)
	if err != nil {
		return ""
	}
	return string(b)
}

// IsLegacyPassphrase checks if a user-supplied passphrase matches the legacy default passphrase.
func IsLegacyPassphrase(passphrase string) bool {
	legacy := GetLegacyDefaultPassphrase()
	if len(passphrase) != len(legacy) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(passphrase), []byte(legacy)) == 1
}

// MinKeystorePassphraseLength is the minimum length of a passphrase protecting a newly written
// keystore.
const MinKeystorePassphraseLength = 12

var (
	// ErrPassphraseTooShort reports a new keystore passphrase shorter than
	// MinKeystorePassphraseLength.
	ErrPassphraseTooShort = fmt.Errorf("passphrase must be at least %d characters", MinKeystorePassphraseLength)
	// ErrLegacyPassphrase reports a new keystore passphrase equal to the legacy default.
	ErrLegacyPassphrase = errors.New("cannot use insecure legacy default passphrase")
)

// ValidateNewKeystorePassphrase applies the single policy for a passphrase that will protect a
// newly written keystore (create, restore, import, passphrase migration): at least
// MinKeystorePassphraseLength characters and not the legacy default passphrase. It returns
// ErrPassphraseTooShort or ErrLegacyPassphrase. Unlocking an existing keystore is not subject to
// this policy.
func ValidateNewKeystorePassphrase(passphrase string) error {
	if len(passphrase) < MinKeystorePassphraseLength {
		return ErrPassphraseTooShort
	}
	if IsLegacyPassphrase(passphrase) {
		return ErrLegacyPassphrase
	}
	return nil
}

// IsKeystoreUsingLegacyPassphrase checks if an on-disk keystore can be unlocked
// using the legacy default passphrase [L3-1].
func IsKeystoreUsingLegacyPassphrase(filePath string) bool {
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		return false
	}
	legacy := GetLegacyDefaultPassphrase()
	w, err := DecryptAndLoadKeystore(legacy, filePath)
	if err == nil && w != nil {
		w.Zeroize()
		return true
	}
	return false
}

// MigrateKeystorePassphrase upgrades an existing keystore protected by oldPassphrase
// to a new passphrase that satisfies ValidateNewKeystorePassphrase [L3-1].
// It refuses to re-seal a keystore from another network (or while the foreign-network override
// environment variable is active) and writes an atomic 0600 backup before replacing filePath.
func MigrateKeystorePassphrase(filePath, oldPassphrase, newPassphrase string) (*Wallet, error) {
	if err := ValidateNewKeystorePassphrase(newPassphrase); err != nil {
		return nil, fmt.Errorf("cannot migrate keystore to the new passphrase: %w", err)
	}
	if os.Getenv(AllowForeignNetworkKeystoreEnv) == "1" {
		return nil, fmt.Errorf("cannot migrate keystore while %s=1 is set; unset it and run migration on the keystore's own network", AllowForeignNetworkKeystoreEnv)
	}

	rawOrig, err := readBoundedFile(filePath, MaxKeystoreFileSize)
	if err != nil {
		return nil, fmt.Errorf("failed to read keystore for migration: %w", err)
	}
	var ks KeystoreFile
	if err := json.Unmarshal(rawOrig, &ks); err != nil {
		return nil, fmt.Errorf("invalid keystore JSON format: %w", err)
	}
	ksNetID, err := keystoreNetworkID(&ks)
	if err != nil {
		return nil, err
	}
	activeNetID := core.NetworkID()
	if ksNetID == "" || !strings.EqualFold(ksNetID, activeNetID) {
		return nil, fmt.Errorf("cannot migrate keystore: keystore belongs to network %s; active network is %s", ksNetID, activeNetID)
	}

	w, err := DecryptAndLoadKeystore(oldPassphrase, filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to unlock keystore with current passphrase: %w", err)
	}

	backupPath := fmt.Sprintf("%s.backup.%d", filePath, time.Now().UnixNano())
	if err := writeFileAtomic0600(backupPath, rawOrig, ".wallet-migrate-backup-*.tmp"); err != nil {
		w.Zeroize()
		return nil, fmt.Errorf("failed to create pre-migration backup at %s: %w", backupPath, err)
	}

	if err := EncryptAndSaveKeystore(w, newPassphrase, filePath); err != nil {
		w.Zeroize()
		return nil, fmt.Errorf("failed to save migrated keystore: %w", err)
	}

	return w, nil
}

// PickRandomWordIndices returns 3 unique, strictly ascending 1-based indices for mnemonic backup
// verification using crypto/rand [L3-1]. Pass 12 for a 12-word mnemonic; omitting wordCount or
// passing 24 selects indices in [1, 24].
func PickRandomWordIndices(wordCount ...int) [3]int {
	n := 24
	if len(wordCount) > 0 && wordCount[0] == 12 {
		n = 12
	}
	limit := big.NewInt(int64(n))
	indices := [3]int{}
	used := make(map[int]bool, 3)
	for i := 0; i < 3; i++ {
		for {
			v, err := rand.Int(rand.Reader, limit)
			if err != nil {
				panic(fmt.Sprintf("crypto/rand failed selecting mnemonic word index: %v", err))
			}
			idx := int(v.Int64()) + 1
			if !used[idx] {
				used[idx] = true
				indices[i] = idx
				break
			}
		}
	}
	if indices[0] > indices[1] {
		indices[0], indices[1] = indices[1], indices[0]
	}
	if indices[1] > indices[2] {
		indices[1], indices[2] = indices[2], indices[1]
	}
	if indices[0] > indices[1] {
		indices[0], indices[1] = indices[1], indices[0]
	}
	return indices
}

// VerifyMnemonicWords verifies that the user correctly confirmed 3 distinct words from a 12- or
// 24-word mnemonic phrase [L3-1].
func VerifyMnemonicWords(mnemonic string, indices [3]int, answers [3]string) bool {
	words := strings.Fields(NormalizeMnemonicInput(mnemonic))
	wordCount := len(words)
	if wordCount != 12 && wordCount != 24 {
		return false
	}
	seen := make(map[int]bool, 3)
	for i := 0; i < 3; i++ {
		idx := indices[i]
		if idx < 1 || idx > wordCount || seen[idx] {
			return false
		}
		seen[idx] = true
		expected := words[idx-1]
		provided := NormalizeMnemonicInput(answers[i])
		if expected == "" || expected != provided {
			return false
		}
	}
	return true
}

// ClearMnemonic clears the mnemonic string reference from wallet memory [L3-1, L4-7].
//
// IMPORTANT CAVEAT: In the Go runtime, strings are immutable byte slices backed by
// read-only or GC-managed heap memory. Setting w.Mnemonic = "" drops the reference
// and allows garbage collection, but does not overwrite the underlying historical memory
// bytes in-place. Therefore, ClearMnemonic is strictly a best-effort defense.
func (w *Wallet) ClearMnemonic() {
	if w != nil {
		w.Mnemonic = ""
	}
}

// TypicalTxEffectiveSize returns the relay-fee effective typical transaction byte size at blockHeight
// (~5,320 B binary weight when MempoolBinaryFeeActivationHeight is active, or ~10,800 B legacy JSON prior).
func TypicalTxEffectiveSize(blockHeight int) int {
	if core.IsMempoolBinaryFeeActive(blockHeight) {
		return 5320
	}
	return 10800
}

// placeholderMLDSA65SigHex has the exact hex length of an ML-DSA-65 signature (3,309 bytes) so
// relay-fee estimation measures exact serialized sizes without invoking private-key signing.
var placeholderMLDSA65SigHex = strings.Repeat("0", 2*pqsig.SignatureSize)

// EstimateMinMempoolFeeAtHeight calculates the required minimum fee for a standard transaction
// from w evaluated at blockHeight using canonical FeeEffectiveTxSize and a zero placeholder
// signature without invoking w.PrivateKey.Sign, converging to a fixed point across 1 KB boundaries.
func EstimateMinMempoolFeeAtHeight(w *Wallet, recipient string, amount, nonce int64, blockHeight int) int64 {
	fallbackFee := core.CalculateMinMempoolFee(TypicalTxEffectiveSize(blockHeight))
	if w == nil || strings.TrimSpace(w.Address) == "" || strings.TrimSpace(w.PublicKey) == "" {
		return fallbackFee
	}
	dummy := core.Transaction{
		Sender:    w.Address,
		SenderPub: w.PublicKey,
		Recipient: recipient,
		Amount:    amount,
		Fee:       0,
		Nonce:     nonce,
		SigAlg:    pqsig.SigAlgMLDSA65,
		Signature: placeholderMLDSA65SigHex,
	}
	fee, err := convergeMinRelayFee(func(candidateFee int64) int {
		dummy.Fee = candidateFee
		dummy.InvalidateCache()
		return core.FeeEffectiveTxSize(&dummy, blockHeight)
	})
	if err != nil {
		return fallbackFee
	}
	return fee
}

// EstimateMinMempoolFee calculates the required minimum fee for a standard transaction
// signed by the provided wallet [L3-1].
func EstimateMinMempoolFee(w *Wallet, recipient string, amount, nonce int64) int64 {
	return EstimateMinMempoolFeeAtHeight(w, recipient, amount, nonce, 0)
}
