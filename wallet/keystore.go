package wallet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

const (
	// KeystoreVersionV1 is the original keystore format: the seed is sealed with AES-256-GCM and
	// no associated data, so the metadata next to it is checked only after decryption. It is still
	// read but never written.
	KeystoreVersionV1 = 1
	// KeystoreVersionV2 seals the seed with the keystore metadata (version, network, address,
	// public key, cipher and KDF parameters) as AES-GCM associated data, so editing any of those
	// fields makes decryption fail.
	KeystoreVersionV2 = 2
	// KeystoreVersion is the format written for every new or re-encrypted keystore.
	KeystoreVersion = KeystoreVersionV2

	// --- Keystore Generation Policy [Follow-up Point 1, Point 3] ---
	// Parameters used when creating NEW keystore files.
	// NOTE ON UNITS:
	// - The JSON field "memory" is specified in kibibytes (KiB, 1024 bytes).
	// - The argon2.IDKey(..., memory uint32, ...) function expects memory in KiB.
	// - Therefore, JSON memory is passed directly to argon2.IDKey without conversion.
	// Generation settings:
	// - 64 MiB (65,536 KiB), 3 iterations, 2 threads (~150ms execution).
	GenArgonMemoryKiB   uint32 = 64 * 1024 // 64 MiB (65,536 KiB)
	GenArgonMemory      uint32 = GenArgonMemoryKiB
	GenArgonIterations  uint32 = 3
	GenArgonParallelism uint8  = 2
	GenArgonKeyLen      uint32 = 32
	StandardSaltLen     int    = 16

	// --- Keystore Verification & Legacy-Read Policy [Follow-up Point 1, Point 3] ---
	// Strict boundaries evaluated BEFORE allocating memory or invoking argon2.IDKey.
	// Platform Resource Budget:
	// - Memory Budget: On a 1GB/2GB RAM SBC running Armbian/Linux, max allowable memory is capped
	//   at 256 MiB (262,144 KiB) to guarantee untrusted keystores cannot trigger the Linux OOM killer.
	// - CPU Budget: Iterations are capped at 30 (< 2.5s on Cortex-A72) to prevent CPU starvation DoS.
	// - Thread Budget: Parallelism is capped at 8 to prevent thread exhaustion.
	// - Concurrency Resource Policy [F-07]:
	//   While individual KDF operations are bounded to 256 MiB / 30 iters / 8 lanes, callers
	//   on memory-constrained systems (such as single-board computers / SBCs with 1-2 GB of RAM)
	//   must limit simultaneous concurrent decryptions using a semaphore (e.g. max 1-2 concurrent
	//   decryptions) to prevent aggregate memory exhaustion from parallel requests.
	MaxKeystoreFileSize = 1024 * 1024 // 1 MB file read limit

	MinVerificationIterations  uint32 = 1
	MaxVerificationIterations  uint32 = 30
	MinVerificationMemoryKiB   uint32 = 8 * 1024   // 8 MiB (8,192 KiB) minimum
	MaxVerificationMemoryKiB   uint32 = 256 * 1024 // 256 MiB (262,144 KiB) maximum verification budget
	MinVerificationMemory      uint32 = MinVerificationMemoryKiB
	MaxVerificationMemory      uint32 = MaxVerificationMemoryKiB
	MinVerificationParallelism uint8  = 1
	MaxVerificationParallelism uint8  = 8

	StandardNonceLen = 12 // Standard 96-bit nonce for AES-GCM
	MinCiphertextLen = 48 // 32-byte seed + 16-byte AES-GCM authentication tag
	MaxCiphertextLen = 1024
)

type KDFParams struct {
	Memory      uint32 `json:"memory"` // Memory usage in KiB (kibibytes)
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
	Salt        string `json:"salt"`
}

type CryptoJSON struct {
	Cipher     string    `json:"cipher"`
	Ciphertext string    `json:"ciphertext"`
	Nonce      string    `json:"nonce"`
	KDF        string    `json:"kdf"`
	KDFParams  KDFParams `json:"kdf_params"`
}

type KeystoreFile struct {
	Version   int    `json:"version"`
	Address   string `json:"address"`
	PublicKey string `json:"public_key"`
	// Network is the Network ID the keystore was created for. Keystores written before this field
	// existed omit it; their network is inferred from the stored address prefix (all such
	// keystores are Testnet keystores).
	Network string     `json:"network,omitempty"`
	Crypto  CryptoJSON `json:"crypto"`
}

// AllowForeignNetworkKeystoreEnv names the environment variable that, when set to "1", lets a
// keystore created for another network be unlocked on the active network. It exists only for
// deliberate recovery; reusing Testnet keys on Mainnet is strongly discouraged.
const AllowForeignNetworkKeystoreEnv = "ARMX_ALLOW_FOREIGN_NETWORK_KEYSTORE"

// keystoreNetworkID returns the network a keystore belongs to: the explicit Network field, or the
// network implied by the stored address prefix. An empty result means it cannot be determined.
func keystoreNetworkID(ks *KeystoreFile) (string, error) {
	addrNet, addrOK := core.NetworkIDForAddress(ks.Address)
	if strings.TrimSpace(ks.Network) != "" {
		netID, ok := canonicalNetworkID(ks.Network)
		if !ok {
			return "", fmt.Errorf("keystore names unknown network %q", ks.Network)
		}
		if addrOK && addrNet != netID {
			return "", errors.New("keystore integrity failure: network field does not match stored address prefix")
		}
		return netID, nil
	}
	if addrOK {
		return addrNet, nil
	}
	return "", nil
}

// canonicalNetworkID maps a network ID or alias ("testnet", "ARMX-TESTNET-1") to the canonical
// network ID, so a hand-edited keystore tag compares correctly with the active network.
func canonicalNetworkID(name string) (string, bool) {
	if strings.TrimSpace(name) == "" {
		return "", false
	}
	hrp, ok := core.AddressHRPForNetwork(name)
	if !ok {
		return "", false
	}
	for _, id := range []string{"ARMX-MAINNET-1", "ARMX-TESTNET-1", "ARMX-REGTEST-1", "ARMX-SOAK-1"} {
		if h, _ := core.AddressHRPForNetwork(id); h == hrp {
			return id, true
		}
	}
	return "", false
}

func writeFileAtomic0600(filePath string, data []byte, tmpPattern string) error {
	dir := filepath.Dir(filePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("failed to create directory: %w", err)
		}
	}
	if tmpPattern == "" {
		tmpPattern = "wallet-*.tmp"
	}

	tmpFile, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return fmt.Errorf("failed to create temporary file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := os.Chmod(tmpPath, 0600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to set 0600 permissions on temporary file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write file data: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync file to disk: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temporary file: %w", err)
	}
	if err := os.Rename(tmpPath, filePath); err != nil {
		// F-02: Retain any existing destination file intact on rename failure.
		return fmt.Errorf("failed to atomically commit file: %w", err)
	}
	tmpPath = ""
	_ = os.Chmod(filePath, 0600)
	return nil
}

func readBoundedFile(filePath string, maxBytes int64) ([]byte, error) {
	fi, err := os.Stat(filePath)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file size (%d bytes) exceeds maximum limit (%d bytes)", fi.Size(), maxBytes)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum size limit of %d bytes", maxBytes)
	}
	return data, nil
}

// validateWalletForKeystore checks that w carries a valid public key and address bound to
// activeNetID before those metadata fields are sealed into version 2 AES-GCM associated data.
func validateWalletForKeystore(w *Wallet, activeNetID string) (string, error) {
	if w == nil {
		return "", errors.New("wallet is nil")
	}
	canonicalNetID, ok := canonicalNetworkID(activeNetID)
	if !ok {
		return "", fmt.Errorf("cannot save keystore: unknown active network %q", activeNetID)
	}
	if strings.TrimSpace(w.Address) == "" || strings.TrimSpace(w.Address) != w.Address {
		return "", errors.New("cannot save keystore: wallet address is empty or contains whitespace")
	}
	pubHex := strings.TrimSpace(w.PublicKey)
	if pubHex == "" || pubHex != w.PublicKey {
		return "", errors.New("cannot save keystore: wallet public key is empty or contains whitespace")
	}
	if !core.ValidateAddressForNetwork(w.Address, canonicalNetID) {
		return "", fmt.Errorf("cannot save keystore: wallet address %q does not belong to active network %s", w.Address, canonicalNetID)
	}
	derivedActive, err := AddressFromPubKeyHex(pubHex)
	if err != nil {
		return "", fmt.Errorf("cannot save keystore: invalid wallet public key: %w", err)
	}
	derivedPayload, err := core.AddressToHex(derivedActive)
	if err != nil {
		return "", fmt.Errorf("cannot save keystore: failed deriving address payload: %w", err)
	}
	storedPayload, err := core.AddressToHexForNetwork(w.Address, canonicalNetID)
	if err != nil || derivedPayload != storedPayload {
		return "", errors.New("cannot save keystore: wallet public key does not match wallet address")
	}
	return canonicalNetID, nil
}

// EncryptAndSaveKeystore encrypts the 32-byte seed using Argon2id + AES-256-GCM and saves to disk
// atomically with strict 0600 permissions, ensuring safe permission enforcement even on overwrite [P2-3, Phase 3].
// It validates passphrase strength and binds verified address, public key, and active network
// metadata into version 2 associated data before sealing.
func EncryptAndSaveKeystore(w *Wallet, passphrase, filePath string) error {
	if w == nil {
		return errors.New("wallet is nil")
	}
	if err := ValidateNewKeystorePassphrase(passphrase); err != nil {
		return err
	}
	return encryptAndSaveKeystoreUncheckedPassphrase(w, passphrase, filePath)
}

func encryptAndSaveKeystoreUncheckedPassphrase(w *Wallet, passphrase, filePath string) error {
	if w == nil {
		return errors.New("wallet is nil")
	}
	if passphrase == "" {
		return errors.New("passphrase cannot be empty")
	}
	if filePath == "" {
		return errors.New("file path cannot be empty")
	}
	activeNetID, err := validateWalletForKeystore(w, core.NetworkID())
	if err != nil {
		return err
	}

	salt := make([]byte, StandardSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("failed to generate random salt: %w", err)
	}

	passBytes := []byte(passphrase)
	key := argon2.IDKey(passBytes, salt, GenArgonIterations, GenArgonMemory, GenArgonParallelism, GenArgonKeyLen)
	clear(passBytes)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("failed to generate random nonce: %w", err)
	}

	ks := KeystoreFile{
		Version:   KeystoreVersion,
		Address:   w.Address,
		PublicKey: w.PublicKey,
		Network:   activeNetID,
		Crypto: CryptoJSON{
			Cipher: "aes-256-gcm",
			Nonce:  hex.EncodeToString(nonce),
			KDF:    "argon2id",
			KDFParams: KDFParams{
				Memory:      GenArgonMemory,
				Iterations:  GenArgonIterations,
				Parallelism: GenArgonParallelism,
				Salt:        hex.EncodeToString(salt),
			},
		},
	}
	ciphertext := gcm.Seal(nil, nonce, w.Seed32[:], keystoreAAD(&ks))
	ks.Crypto.Ciphertext = hex.EncodeToString(ciphertext)

	data, err := json.MarshalIndent(ks, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal keystore JSON: %w", err)
	}

	// Atomic write using temporary file in the same directory [Phase 3]
	if err := writeFileAtomic0600(filePath, data, "wallet-*.tmp"); err != nil {
		return err
	}

	return nil
}

// CreateNewWalletKeystore creates or restores a wallet keystore at filePath.
// If the destination file already exists, it automatically creates a timestamped backup
// (<filePath>.backup.<timestamp>) before saving the new wallet, unless force is true [T15].
func CreateNewWalletKeystore(w *Wallet, passphrase, filePath string, force bool) (string, error) {
	var backupPath string
	if _, err := os.Stat(filePath); err == nil {
		if !force {
			backupPath = fmt.Sprintf("%s.backup.%d", filePath, time.Now().UnixNano())
			data, err := readBoundedFile(filePath, MaxKeystoreFileSize)
			if err != nil {
				return "", fmt.Errorf("failed to read existing wallet for backup: %w", err)
			}
			if err := writeFileAtomic0600(backupPath, data, ".wallet-backup-*.tmp"); err != nil {
				return "", fmt.Errorf("failed to write wallet backup at %s: %w", backupPath, err)
			}
		}
	}
	if err := EncryptAndSaveKeystore(w, passphrase, filePath); err != nil {
		return "", err
	}
	return backupPath, nil
}

// DecryptAndLoadKeystore loads an encrypted keystore file, enforces size/parameter bounds,
// and restores the Wallet with correct passphrase [P2-3, Phase 3].
func DecryptAndLoadKeystore(passphrase, filePath string) (*Wallet, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase cannot be empty")
	}

	fi, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat keystore file: %w", err)
	}
	if fi.Size() > MaxKeystoreFileSize {
		return nil, fmt.Errorf("keystore file size (%d bytes) exceeds maximum allowable limit (%d bytes)", fi.Size(), MaxKeystoreFileSize)
	}
	if fi.Size() == 0 {
		return nil, errors.New("keystore file is empty")
	}

	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open keystore file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxKeystoreFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read keystore file: %w", err)
	}
	if int64(len(data)) > MaxKeystoreFileSize {
		return nil, fmt.Errorf("keystore file exceeds maximum size limit of %d bytes", MaxKeystoreFileSize)
	}

	var ks KeystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		return nil, fmt.Errorf("invalid keystore JSON format: %w", err)
	}

	// 1. Version & suite validation (the version 2 network requirement is checked below, after the
	// address and public key, so a keystore missing those reports the more basic defect first).
	if ks.Version != KeystoreVersionV1 && ks.Version != KeystoreVersionV2 {
		return nil, checkKeystoreVersion(&ks)
	}
	if ks.Crypto.Cipher != "aes-256-gcm" || ks.Crypto.KDF != "argon2id" {
		return nil, fmt.Errorf("unsupported crypto suite: %s/%s", ks.Crypto.KDF, ks.Crypto.Cipher)
	}
	// Every keystore this software writes stores the address and public key. Without them the
	// network binding below cannot be determined and the post-decryption binding checks have
	// nothing to compare, so a keystore missing either field is refused outright.
	if strings.TrimSpace(ks.Address) == "" {
		return nil, errors.New("keystore integrity failure: missing stored address")
	}
	if strings.TrimSpace(ks.PublicKey) == "" {
		return nil, errors.New("keystore integrity failure: missing stored public key")
	}
	if err := checkKeystoreVersion(&ks); err != nil {
		return nil, err
	}

	// 1b. Network binding: refuse a keystore of another network before the passphrase is used,
	// so a Testnet key is never unlocked on Mainnet (or vice versa) by accident.
	ksNetID, err := keystoreNetworkID(&ks)
	if err != nil {
		return nil, err
	}
	activeNetID := core.NetworkID()
	foreignNetwork := ksNetID != "" && !strings.EqualFold(ksNetID, activeNetID)
	allowForeign := os.Getenv(AllowForeignNetworkKeystoreEnv) == "1"
	if foreignNetwork && !allowForeign {
		return nil, fmt.Errorf("keystore belongs to network %s; active network is %s (refusing to unlock; set %s=1 only for deliberate recovery)",
			ksNetID, activeNetID, AllowForeignNetworkKeystoreEnv)
	}

	// 2. Strict KDF parameter range validation BEFORE calling argon2.IDKey [Phase 3, Follow-up Point 1, Point 3]
	kdf := ks.Crypto.KDFParams
	if err := ValidateKDFParameters(kdf); err != nil {
		return nil, err
	}

	// 3. Strict cryptographic artifact length validation BEFORE Argon2 allocation
	salt, err := hex.DecodeString(kdf.Salt)
	if err != nil {
		return nil, fmt.Errorf("invalid salt encoding: %w", err)
	}
	if len(salt) != StandardSaltLen {
		return nil, fmt.Errorf("invalid salt length %d bytes (expected %d)", len(salt), StandardSaltLen)
	}

	nonce, err := hex.DecodeString(ks.Crypto.Nonce)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce encoding: %w", err)
	}
	if len(nonce) != StandardNonceLen {
		return nil, fmt.Errorf("invalid nonce length %d bytes (expected %d)", len(nonce), StandardNonceLen)
	}

	ciphertext, err := hex.DecodeString(ks.Crypto.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid ciphertext encoding: %w", err)
	}
	if len(ciphertext) < MinCiphertextLen || len(ciphertext) > MaxCiphertextLen {
		return nil, fmt.Errorf("invalid ciphertext length %d bytes (must be between %d and %d)", len(ciphertext), MinCiphertextLen, MaxCiphertextLen)
	}

	// 4. Parameter validation passed: perform Argon2 key derivation
	passBytes := []byte(passphrase)
	key := argon2.IDKey(passBytes, salt, kdf.Iterations, kdf.Memory, kdf.Parallelism, GenArgonKeyLen)
	clear(passBytes)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// Version 1 keystores were sealed without associated data; version 2 binds the metadata.
	var aad []byte
	if ks.Version == KeystoreVersionV2 {
		aad = keystoreAAD(&ks)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("decryption failed: invalid passphrase or corrupted keystore")
	}
	defer clear(plaintext)

	if len(plaintext) != 32 {
		return nil, fmt.Errorf("invalid decrypted seed length %d (expected 32)", len(plaintext))
	}

	var seed32 [32]byte
	copy(seed32[:], plaintext)
	defer clear(seed32[:])

	w, err := WalletFromSeed(seed32)
	if err != nil {
		return nil, err
	}

	// Verify cryptographic binding between decrypted seed and unencrypted keystore metadata.
	// w.Address is always derived for the active network.
	bound := core.MatchAddress(ks.Address, w.Address)
	if !bound && foreignNetwork {
		// Deliberate foreign-network unlock: the stored address carries the other network's
		// prefix, so compare the network-independent payloads instead.
		storedHex, errStored := core.AddressToHexForNetwork(ks.Address, ksNetID)
		derivedHex, errDerived := core.AddressToHex(w.Address)
		bound = errStored == nil && errDerived == nil && storedHex == derivedHex
	}
	if !bound {
		w.Zeroize()
		return nil, errors.New("keystore integrity failure: stored address does not match decrypted private key")
	}
	if foreignNetwork {
		core.LogWarn(core.LogCategoryValidation, "keystore created for %s unlocked on %s via %s=1; reusing keys across networks is discouraged",
			ksNetID, activeNetID, AllowForeignNetworkKeystoreEnv)
	}
	if !strings.EqualFold(strings.TrimSpace(ks.PublicKey), w.PublicKey) {
		w.Zeroize()
		return nil, errors.New("keystore integrity failure: stored public key does not match decrypted private key")
	}

	return w, nil
}

// ValidateKDFParameters verifies that Argon2id parameters fall strictly within platform resource limits [Follow-up Point 1].
// Note: kdf.Memory is in KiB (kibibytes = 1024 bytes). Min is 8,192 KiB (8 MiB); Max is 262,144 KiB (256 MiB).
func ValidateKDFParameters(kdf KDFParams) error {
	if kdf.Iterations < MinVerificationIterations || kdf.Iterations > MaxVerificationIterations {
		return fmt.Errorf("invalid Argon2 iterations %d: must be between %d and %d", kdf.Iterations, MinVerificationIterations, MaxVerificationIterations)
	}
	if kdf.Memory < MinVerificationMemoryKiB || kdf.Memory > MaxVerificationMemoryKiB {
		return fmt.Errorf("invalid Argon2 memory %d KiB: must be between %d KiB (8 MiB) and %d KiB (256 MiB)", kdf.Memory, MinVerificationMemoryKiB, MaxVerificationMemoryKiB)
	}
	if kdf.Parallelism < MinVerificationParallelism || kdf.Parallelism > MaxVerificationParallelism {
		return fmt.Errorf("invalid Argon2 parallelism %d: must be between %d and %d", kdf.Parallelism, MinVerificationParallelism, MaxVerificationParallelism)
	}
	return nil
}

// PromptPassphrase reads a passphrase from the specified environment variable,
// or prompts the user securely in terminal without echoing characters [P2-3].
func PromptPassphrase(envVar, promptMsg string) (string, error) {
	if envVar != "" {
		if pass := os.Getenv(envVar); pass != "" {
			return pass, nil
		}
	}

	fmt.Print(promptMsg)
	bytePass, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return "", fmt.Errorf("failed to read password from terminal: %w", err)
	}

	pass := string(bytePass)
	clear(bytePass)
	if pass == "" {
		return "", errors.New("passphrase cannot be empty")
	}
	return pass, nil
}
