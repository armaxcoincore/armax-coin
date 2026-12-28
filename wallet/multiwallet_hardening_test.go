//go:build testhooks

package wallet

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/armaxcoincore/armax-coin/core"
)

func TestMultiWallet_ImportGuardsNetworkPubKeyAndCanonicalJSON(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
	t.Cleanup(func() { core.SetNetworkForTesting(false) })
	t.Cleanup(func() { _ = core.SetNetwork("testnet") })

	// Create a valid Mainnet keystore and a valid Testnet keystore.
	if err := core.SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}
	mainW, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet mainnet: %v", err)
	}
	defer mainW.Zeroize()
	mainPath := filepath.Join(t.TempDir(), "mainnet.json")
	const pass = "ImportGuardPassphrase#2026"
	if err := EncryptAndSaveKeystore(mainW, pass, mainPath); err != nil {
		t.Fatalf("EncryptAndSaveKeystore mainnet: %v", err)
	}
	mainRaw, err := os.ReadFile(mainPath)
	if err != nil {
		t.Fatalf("ReadFile mainnet: %v", err)
	}

	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	testW, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet testnet: %v", err)
	}
	defer testW.Zeroize()
	testPath := filepath.Join(t.TempDir(), "testnet.json")
	if err := EncryptAndSaveKeystore(testW, pass, testPath); err != nil {
		t.Fatalf("EncryptAndSaveKeystore testnet: %v", err)
	}
	testRaw, err := os.ReadFile(testPath)
	if err != nil {
		t.Fatalf("ReadFile testnet: %v", err)
	}
	var baseKS KeystoreFile
	if err := json.Unmarshal(testRaw, &baseKS); err != nil {
		t.Fatalf("Unmarshal testnet keystore: %v", err)
	}

	wm := NewWalletManagerForDir(t.TempDir())

	// 1. Cross-network keystore (Mainnet imported while active network is Testnet) must be rejected.
	if _, err := wm.ImportKeystoreJSON("foreign-mainnet", mainRaw); err == nil || !strings.Contains(err.Error(), "ARMX-MAINNET-1") {
		t.Fatalf("expected cross-network import rejection, got: %v", err)
	}

	// 2. Contradictory network tag (Testnet address paired with Mainnet network field) must be rejected.
	contradictory := baseKS
	contradictory.Network = "ARMX-MAINNET-1"
	contradictoryRaw, _ := json.Marshal(contradictory)
	if _, err := wm.ImportKeystoreJSON("contradictory-net", contradictoryRaw); err == nil {
		t.Fatal("expected contradictory network tag import to be rejected")
	}

	// 3. Missing PublicKey on V2 and V1 must be rejected.
	noPubV2 := baseKS
	noPubV2.PublicKey = ""
	noPubV2Raw, _ := json.Marshal(noPubV2)
	if _, err := wm.ImportKeystoreJSON("no-pub-v2", noPubV2Raw); err == nil || !strings.Contains(err.Error(), "missing stored public key") {
		t.Fatalf("expected V2 missing PublicKey rejection, got: %v", err)
	}

	noPubV1 := baseKS
	noPubV1.Version = KeystoreVersionV1
	noPubV1.Network = ""
	noPubV1.PublicKey = ""
	noPubV1Raw, _ := json.Marshal(noPubV1)
	if _, err := wm.ImportKeystoreJSON("no-pub-v1", noPubV1Raw); err == nil || !strings.Contains(err.Error(), "missing stored public key") {
		t.Fatalf("expected V1 missing PublicKey rejection, got: %v", err)
	}

	// 4. Trailing JSON data must be rejected.
	trailingRaw := append(append([]byte(nil), testRaw...), []byte(`{"extra":1}`)...)
	if _, err := wm.ImportKeystoreJSON("trailing", trailingRaw); err == nil {
		t.Fatal("expected trailing JSON data import to be rejected")
	}

	// 5. Valid keystore with extraneous unknown field is canonically re-marshaled (dropping extra
	// fields while preserving V2 AAD decryption) and receives ID "default" on an empty manager.
	var doc map[string]any
	if err := json.Unmarshal(testRaw, &doc); err != nil {
		t.Fatalf("Unmarshal map: %v", err)
	}
	doc["untrusted_extra_field"] = "must-not-persist"
	withExtraRaw, _ := json.Marshal(doc)

	entry, err := wm.ImportKeystoreJSON("Imported Canonical", withExtraRaw)
	if err != nil {
		t.Fatalf("ImportKeystoreJSON valid with extra field failed: %v", err)
	}
	if entry.ID != "default" || entry.FilePath != WalletFileName {
		t.Fatalf("expected first imported wallet to use default/wallet.json, got %+v", entry)
	}
	savedPath, err := wm.ResolvePath(entry.ID)
	if err != nil {
		t.Fatalf("ResolvePath: %v", err)
	}
	savedBytes, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatalf("ReadFile saved keystore: %v", err)
	}
	if bytes.Contains(savedBytes, []byte("untrusted_extra_field")) {
		t.Fatal("imported keystore was written verbatim instead of canonical re-marshal")
	}
	decrypted, err := wm.DecryptWallet(entry.ID, pass)
	if err != nil {
		t.Fatalf("DecryptWallet after canonical re-marshal failed: %v", err)
	}
	defer decrypted.Zeroize()
	if decrypted.Address != testW.Address {
		t.Fatalf("decrypted address %s != %s", decrypted.Address, testW.Address)
	}
}

func TestMultiWallet_RollbackOnIndexSaveFailure(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}

	netDir := t.TempDir()
	wm := NewWalletManagerForDir(netDir)

	e1, w1, mn1, err := wm.Create("Wallet One", "RollbackPassOne#2026")
	if err != nil {
		t.Fatalf("Create 1: %v", err)
	}
	defer w1.Zeroize()
	e2, w2, _, err := wm.Create("Wallet Two", "RollbackPassTwo#2026")
	if err != nil {
		t.Fatalf("Create 2: %v", err)
	}
	defer w2.Zeroize()

	// Prepare an external keystore for ImportKeystoreJSON rollback test.
	extW, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet ext: %v", err)
	}
	defer extW.Zeroize()
	extPath := filepath.Join(t.TempDir(), "ext.json")
	if err := EncryptAndSaveKeystore(extW, "RollbackPassExt#2026", extPath); err != nil {
		t.Fatalf("EncryptAndSaveKeystore ext: %v", err)
	}
	extRaw, err := os.ReadFile(extPath)
	if err != nil {
		t.Fatalf("ReadFile ext: %v", err)
	}

	listWalletFiles := func() []string {
		entries, err := os.ReadDir(filepath.Join(netDir, walletsSubDirName))
		if err != nil {
			t.Fatalf("ReadDir wallets: %v", err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}
	beforeFiles := listWalletFiles()

	// Replace wallets_index.json with a directory so os.Rename in saveLocked() fails deterministically.
	indexPath := filepath.Join(netDir, walletIndexFileName)
	if err := os.Remove(indexPath); err != nil {
		t.Fatalf("Remove index: %v", err)
	}
	if err := os.Mkdir(indexPath, 0700); err != nil {
		t.Fatalf("Mkdir blocking index: %v", err)
	}

	checkInvariant := func(op string) {
		t.Helper()
		list := wm.List()
		if len(list) != 2 {
			t.Fatalf("%s: expected 2 wallets after rollback, got %d", op, len(list))
		}
		active, ok := wm.Active()
		if !ok || active.ID != e2.ID || active.Label != "Wallet Two" {
			t.Fatalf("%s: active wallet mutated despite save failure: ok=%v active=%+v", op, ok, active)
		}
		afterFiles := listWalletFiles()
		if len(afterFiles) != len(beforeFiles) {
			t.Fatalf("%s: orphan keystore file left on disk: before=%v after=%v", op, beforeFiles, afterFiles)
		}
	}

	if _, err := wm.Select(e1.ID); err == nil {
		t.Fatal("Select succeeded despite blocked index")
	}
	checkInvariant("Select")

	if _, err := wm.Rename(e2.ID, "Renamed Label"); err == nil {
		t.Fatal("Rename succeeded despite blocked index")
	}
	checkInvariant("Rename")

	if _, _, _, err := wm.Create("Failed Create", "RollbackPassThree#26"); err == nil {
		t.Fatal("Create succeeded despite blocked index")
	}
	checkInvariant("Create")

	if _, _, err := wm.Restore("Failed Restore", mn1, "RollbackPassFour#26"); err == nil {
		t.Fatal("Restore succeeded despite blocked index")
	}
	checkInvariant("Restore")

	if _, err := wm.ImportKeystoreJSON("Failed Import", extRaw); err == nil {
		t.Fatal("ImportKeystoreJSON succeeded despite blocked index")
	}
	checkInvariant("ImportKeystoreJSON")
}

func TestMultiWallet_SymlinkEscapeAndOversizedIndexRejected(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}

	// 1. Oversized wallets_index.json (> maxWalletIndexFileSize) is rejected by loadLocked().
	bigDir := t.TempDir()
	bigIndexPath := filepath.Join(bigDir, walletIndexFileName)
	if err := os.WriteFile(bigIndexPath, bytes.Repeat([]byte(" "), maxWalletIndexFileSize+1), 0600); err != nil {
		t.Fatalf("write oversized index: %v", err)
	}
	bigWM := NewWalletManagerForDir(bigDir)
	bigWM.mu.Lock()
	err := bigWM.loadLocked()
	bigWM.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected oversized index rejection, got: %v", err)
	}

	// 2. Directory symlink/junction escaping netDir via wallets/ must be rejected.
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "outside.json")
	if err := os.WriteFile(outsideSecret, []byte(`{"secret":true}`), 0600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	netDir := t.TempDir()
	walletsLink := filepath.Join(netDir, walletsSubDirName)
	symlinkCreated := false
	if err := os.Symlink(outsideDir, walletsLink); err == nil {
		symlinkCreated = true
	} else if runtime.GOOS == "windows" {
		// Directory junctions work without SeCreateSymbolicLinkPrivilege on Windows and are
		// resolved by filepath.EvalSymlinks.
		cmd := exec.Command("cmd", "/c", "mklink", "/J", walletsLink, outsideDir)
		if out, jErr := cmd.CombinedOutput(); jErr == nil {
			symlinkCreated = true
		} else {
			t.Skipf("cannot create symlink (%v) or junction (%v: %s) in this environment", err, jErr, string(out))
		}
	} else {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if !symlinkCreated {
		t.Fatal("failed to create directory link for test")
	}

	wm := NewWalletManagerForDir(netDir)
	wm.mu.Lock()
	_, resolveExistingErr := wm.resolveSafePathLocked(filepath.Join(walletsSubDirName, "outside.json"))
	_, resolveNewErr := wm.resolveSafePathLocked(filepath.Join(walletsSubDirName, "w_new.json"))
	wm.mu.Unlock()
	if resolveExistingErr == nil || !strings.Contains(resolveExistingErr.Error(), "symlink") {
		t.Fatalf("expected existing symlink escape rejection, got: %v", resolveExistingErr)
	}
	if resolveNewErr == nil || !strings.Contains(resolveNewErr.Error(), "symlink") {
		t.Fatalf("expected non-existent target via symlinked dir rejection, got: %v", resolveNewErr)
	}

	// Ensure creating a second wallet (which targets wallets/<id>.json) fails and writes nothing outside.
	_, wFirst, _, err := wm.Create("First", "SymlinkTestPass#2026")
	if err != nil {
		t.Fatalf("Create first wallet in root: %v", err)
	}
	defer wFirst.Zeroize()
	if _, _, _, err := wm.Create("Escape", "SymlinkTestPass#2026"); err == nil {
		t.Fatal("Create escaped into symlinked wallets directory")
	}
	outsideEntries, err := os.ReadDir(outsideDir)
	if err != nil {
		t.Fatalf("ReadDir outsideDir: %v", err)
	}
	if len(outsideEntries) != 1 || outsideEntries[0].Name() != "outside.json" {
		t.Fatalf("unexpected files created in outsideDir: %v", outsideEntries)
	}

	// 3. When file symlinks are permitted, test file symlink and dangling symlink rejection too.
	fileLinkNetDir := t.TempDir()
	fileLinkPath := filepath.Join(fileLinkNetDir, WalletFileName)
	danglingTarget := filepath.Join(outsideDir, "dangling_new.json")
	if err := os.Symlink(danglingTarget, fileLinkPath); err == nil {
		wm2 := NewWalletManagerForDir(fileLinkNetDir)
		wm2.mu.Lock()
		_, err = wm2.resolveSafePathLocked(WalletFileName)
		wm2.mu.Unlock()
		if err == nil {
			t.Fatal("dangling symlink wallet.json was accepted")
		}
	}
}

func TestMultiWallet_UTF8RuneSafeLabelTruncation(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}

	wm := NewWalletManagerForDir(t.TempDir())
	// 60 multi-byte runes (195 bytes): byte slicing at 48 would corrupt UTF-8.
	longUTF8 := strings.Repeat("日本語🔐", 15)

	entry, w, _, err := wm.Create(longUTF8, "UTF8LabelPassphrase#2026")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer w.Zeroize()
	if !utf8.ValidString(entry.Label) {
		t.Fatalf("Create produced invalid UTF-8 label: %q", entry.Label)
	}
	if got := utf8.RuneCountInString(entry.Label); got != maxWalletLabelRunes {
		t.Fatalf("Create label rune count = %d, want %d", got, maxWalletLabelRunes)
	}

	renamed, err := wm.Rename(entry.ID, strings.Repeat("€漢字🚀", 20))
	if err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if !utf8.ValidString(renamed.Label) {
		t.Fatalf("Rename produced invalid UTF-8 label: %q", renamed.Label)
	}
	if got := utf8.RuneCountInString(renamed.Label); got != maxWalletLabelRunes {
		t.Fatalf("Rename label rune count = %d, want %d", got, maxWalletLabelRunes)
	}
}

func TestKeystore_SaveValidationAndSafeMigration(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
	t.Cleanup(func() { core.SetNetworkForTesting(false) })
	t.Cleanup(func() { _ = core.SetNetwork("testnet") })

	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	w, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	defer w.Zeroize()
	other, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet other: %v", err)
	}
	defer other.Zeroize()

	dir := t.TempDir()
	const strongPass = "StrongKeystorePass#2026"

	// 1. EncryptAndSaveKeystore enforces passphrase policy.
	if err := EncryptAndSaveKeystore(w, "short", filepath.Join(dir, "short.json")); !errors.Is(err, ErrPassphraseTooShort) {
		t.Fatalf("expected ErrPassphraseTooShort, got: %v", err)
	}
	if err := EncryptAndSaveKeystore(w, GetLegacyDefaultPassphrase(), filepath.Join(dir, "legacy.json")); !errors.Is(err, ErrLegacyPassphrase) {
		t.Fatalf("expected ErrLegacyPassphrase, got: %v", err)
	}

	// 2. EncryptAndSaveKeystore validates address, public key, and active network before V2 AAD.
	badNoAddr := *w
	badNoAddr.Address = ""
	if err := EncryptAndSaveKeystore(&badNoAddr, strongPass, filepath.Join(dir, "noaddr.json")); err == nil {
		t.Fatal("saved keystore with empty address")
	}

	badNoPub := *w
	badNoPub.PublicKey = ""
	if err := EncryptAndSaveKeystore(&badNoPub, strongPass, filepath.Join(dir, "nopub.json")); err == nil {
		t.Fatal("saved keystore with empty public key")
	}

	badMismatch := *w
	badMismatch.PublicKey = other.PublicKey
	if err := EncryptAndSaveKeystore(&badMismatch, strongPass, filepath.Join(dir, "mismatch.json")); err == nil {
		t.Fatal("saved keystore with mismatched public key")
	}

	// Testnet wallet cannot be sealed while active network is Mainnet.
	if err := core.SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}
	if err := EncryptAndSaveKeystore(w, strongPass, filepath.Join(dir, "crossnet.json")); err == nil {
		t.Fatal("saved Testnet wallet while Mainnet is active")
	}

	// 3. MigrateKeystorePassphrase: save legacy Testnet keystore, then verify foreign-network
	// refusal, env-override refusal, and pre-overwrite 0600 backup on same-network migration.
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	migDir := t.TempDir()
	migPath := filepath.Join(migDir, "wallet.json")
	legacyPass := GetLegacyDefaultPassphrase()
	if err := encryptAndSaveKeystoreUncheckedPassphrase(w, legacyPass, migPath); err != nil {
		t.Fatalf("seed legacy keystore: %v", err)
	}
	origBytes, err := os.ReadFile(migPath)
	if err != nil {
		t.Fatalf("ReadFile original: %v", err)
	}

	// Refuse when ARMX_ALLOW_FOREIGN_NETWORK_KEYSTORE=1 is set on same network.
	t.Setenv(AllowForeignNetworkKeystoreEnv, "1")
	if _, err := MigrateKeystorePassphrase(migPath, legacyPass, strongPass); err == nil {
		t.Fatal("MigrateKeystorePassphrase succeeded while ARMX_ALLOW_FOREIGN_NETWORK_KEYSTORE=1")
	}

	// Refuse on foreign network (Mainnet) even with override enabled.
	if err := core.SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}
	if _, err := MigrateKeystorePassphrase(migPath, legacyPass, strongPass); err == nil {
		t.Fatal("MigrateKeystorePassphrase re-sealed foreign keystore with override set")
	}
	t.Setenv(AllowForeignNetworkKeystoreEnv, "")
	if _, err := MigrateKeystorePassphrase(migPath, legacyPass, strongPass); err == nil {
		t.Fatal("MigrateKeystorePassphrase migrated foreign keystore")
	}

	// Verify original file is untouched and no backup was created by failed attempts.
	afterFail, _ := os.ReadFile(migPath)
	if !bytes.Equal(origBytes, afterFail) {
		t.Fatal("failed migration modified original keystore file")
	}
	entriesBefore, _ := os.ReadDir(migDir)
	if len(entriesBefore) != 1 {
		t.Fatalf("failed migration created unexpected files: %d", len(entriesBefore))
	}

	// Succeed on matching network and create a 0600 backup containing original pre-migration bytes.
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	migratedW, err := MigrateKeystorePassphrase(migPath, legacyPass, strongPass)
	if err != nil {
		t.Fatalf("MigrateKeystorePassphrase: %v", err)
	}
	defer migratedW.Zeroize()

	entriesAfter, err := os.ReadDir(migDir)
	if err != nil {
		t.Fatalf("ReadDir migDir: %v", err)
	}
	var backupFile string
	for _, e := range entriesAfter {
		if strings.HasPrefix(e.Name(), "wallet.json.backup.") {
			backupFile = filepath.Join(migDir, e.Name())
		}
	}
	if backupFile == "" {
		t.Fatal("MigrateKeystorePassphrase did not create a pre-migration backup file")
	}
	backupBytes, err := os.ReadFile(backupFile)
	if err != nil {
		t.Fatalf("ReadFile backup: %v", err)
	}
	if !bytes.Equal(backupBytes, origBytes) {
		t.Fatal("pre-migration backup bytes do not match original keystore")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(backupFile)
		if err != nil {
			t.Fatalf("Stat backup: %v", err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("backup permissions = %o, want 0600", fi.Mode().Perm())
		}
	}
	reloaded, err := DecryptAndLoadKeystore(strongPass, migPath)
	if err != nil || reloaded.Address != w.Address {
		t.Fatalf("reloaded migrated keystore failed: w=%v err=%v", reloaded, err)
	}
	reloaded.Zeroize()
}
