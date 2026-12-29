package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
	"github.com/armaxcoincore/armax-coin/wallet"
	"golang.org/x/term"
)

const (
	DefaultWalletFile       = "wallet.json"
	PassphraseEnvVar        = "ARMX_WALLET_PASSPHRASE"
	maxBalanceResponseBytes = 4 << 20
	maxRPCResponseBytes     = 16 << 20
	maxRescanPages          = 500
	maxRescanRecords        = 100_000
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "multisig" {
		os.Exit(runMultisig(os.Args[2:], multisigEnv{
			stdout:     os.Stdout,
			stderr:     os.Stderr,
			stdin:      os.Stdin,
			passphrase: func() (string, error) { return getPassphrase(false) },
		}))
	}
	flag.Usage = printUsage
	networkPtr := flag.String("network", "testnet", "Network profile (testnet, mainnet) [L1-3, L4-1]")
	localMainnetPtr := flag.Bool("local-mainnet", false, "Enable strictly local, isolated Mainnet mode (loopback only, no public seeds) [L4-1]")
	createPtr := flag.Bool("create", false, "Create a new quantum-safe wallet with 24-word recovery mnemonic")
	newAddressPtr := flag.Bool("newaddress", false, "Create a new quantum-safe address/wallet (deprecated alias for -create)")
	restorePtr := flag.String("restore", "", "Restore wallet from BIP-39 mnemonic phrase (deprecated via flag: leaks to process table)")
	restoreInteractivePtr := flag.Bool("restore-interactive", false, "Restore wallet interactively with masked input prompt [HIGH-06]")
	balancePtr := flag.String("balance", "", "Check balance of a specific wallet address")
	getBalancePtr := flag.String("getbalance", "", "Check balance of a specific wallet address (deprecated alias for -balance)")
	addressPtr := flag.Bool("address", false, "Display address from encrypted keystore file")
	listAddressesPtr := flag.Bool("listaddresses", false, "List all addresses available in keystore file")
	backupPtr := flag.String("backup", "", "Safely backup wallet keystore file to specified destination path")
	walletCheckPtr := flag.Bool("walletcheck", false, "Verify that wallet keystore can be opened, decrypted, and is cryptographically consistent")
	rescanPtr := flag.Bool("rescan", false, "Rescan blockchain transactions for active wallet address")
	getTxPtr := flag.String("gettransaction", "", "Display detailed transaction information for a given TXID")
	mempoolPtr := flag.Bool("mempool", false, "Display unconfirmed transactions waiting in the daemon mempool")
	getMempoolPtr := flag.Bool("getmempool", false, "Display unconfirmed transactions waiting in the daemon mempool (deprecated alias for -mempool)")
	getMempoolInfoPtr := flag.Bool("getmempoolinfo", false, "Display unconfirmed transactions waiting in the daemon mempool (deprecated alias for -mempool)")
	filePtr := flag.String("file", DefaultWalletFile, "Wallet keystore file path (default: wallet.json)")
	walletPtr := flag.String("wallet", "", "Wallet keystore file path (deprecated alias for -file)")
	forcePtr := flag.Bool("force", false, "Force overwrite existing wallet file without creating backup [T15]")
	daemonPtr := flag.String("daemon", "", "RPC daemon URL for balance queries (default: profile port)")
	rpcUserPtr := flag.String("rpcuser", os.Getenv("ARMX_RPC_USER"), "Username for RPC authentication (or ARMX_RPC_USER)")
	rpcPasswordPtr := flag.String("rpcpassword", os.Getenv("ARMX_RPC_PASSWORD"), "Password for RPC authentication (prefer ARMX_RPC_PASSWORD env var)")
	portPtr := flag.String("port", "", "RPC Daemon port (deprecated: use -rpcport)")
	rpcPortPtr := flag.String("rpcport", "", "RPC Daemon port (overrides default)")
	p2pPortPtr := flag.String("p2p", "", "P2P port (deprecated: use -p2pport)")
	p2pPortNewPtr := flag.String("p2pport", "", "P2P port (overrides default)")
	dataDirPtr := flag.String("datadir", "", "Custom data directory")
	infoPtr := flag.Bool("info", false, "Display active network profile configuration and exit [L3-8]")
	versionPtr := flag.Bool("version", false, "Display software release version and exit [L4-4]")
	flag.Parse()

	if *versionPtr {
		fmt.Printf("armwallet v%s\n", core.Version)
		return
	}

	effRPCPort := *rpcPortPtr
	effP2PPort := *p2pPortNewPtr

	// Check deprecated flags with explicit warnings [L4-8]
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "port" {
			fmt.Fprintln(os.Stderr, "[!] Warning: -port is deprecated, please use -rpcport instead")
			if effRPCPort == "" {
				effRPCPort = *portPtr
			}
		}
		if f.Name == "p2p" {
			fmt.Fprintln(os.Stderr, "[!] Warning: -p2p is deprecated, please use -p2pport instead")
			if effP2PPort == "" {
				effP2PPort = *p2pPortPtr
			}
		}
	})

	legacyAliases := map[string]string{
		"newaddress":     "create",
		"getbalance":     "balance",
		"getmempool":     "mempool",
		"getmempoolinfo": "mempool",
		"wallet":         "file",
	}
	flag.Visit(func(f *flag.Flag) {
		if repl, ok := legacyAliases[f.Name]; ok {
			fmt.Fprintf(os.Stderr, "[!] Warning: -%s is a deprecated alias, please use -%s instead\n", f.Name, repl)
		}
		if f.Name == "rpcpassword" {
			fmt.Fprintln(os.Stderr, "[!] Warning: passing -rpcpassword via CLI flag exposes secrets in process lists; prefer ARMX_RPC_PASSWORD env var.")
		}
	})

	if *dataDirPtr != "" {
		_ = os.Setenv("ARMX_DATA_DIR", *dataDirPtr)
	}

	fileExplicit := false
	restoreExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "file" || f.Name == "wallet" {
			fileExplicit = true
		}
		if f.Name == "restore" {
			restoreExplicit = true
		}
	})

	netChoice := *networkPtr
	isExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "network" {
			isExplicit = true
		}
	})
	if !isExplicit {
		if envNet := os.Getenv("ARMX_NETWORK"); envNet != "" {
			if strings.EqualFold(envNet, "regtest") {
				fmt.Fprintln(os.Stderr, "[!] Note: regtest profile cannot be selected via environment variable. Please specify '-network regtest' explicitly.")
			} else {
				netChoice = envNet
			}
		}
	}
	if strings.EqualFold(netChoice, "regtest") && !isExplicit {
		fmt.Fprintln(os.Stderr, "[-] Error: regtest profile cannot be selected without explicit flag '-network regtest'")
		os.Exit(1)
	}
	if *localMainnetPtr {
		core.EnableLocalMainnet()
		if !isExplicit || strings.EqualFold(netChoice, "mainnet") {
			netChoice = "mainnet"
		} else {
			fmt.Fprintf(os.Stderr, "[-] Error: -local-mainnet cannot be combined with network '%s' (mainnet required)\n", netChoice)
			os.Exit(1)
		}
	}

	cliNet, err := core.ResolveCLINetwork(netChoice)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] Invalid network profile '%s': %v\n", netChoice, err)
		os.Exit(1)
	}
	if err := core.SetNetwork(netChoice); err != nil {
		fmt.Fprintf(os.Stderr, "[-] Failed to set network profile '%s': %v\n", netChoice, err)
		os.Exit(1)
	}
	activeNet := core.GetActiveNetwork()

	var targetWalletPath string
	if fileExplicit {
		targetWalletPath = *filePtr
		if *walletPtr != "" {
			targetWalletPath = *walletPtr
		}
	} else {
		targetWalletPath = wallet.GetDefaultWalletPathForNetwork(netChoice)
	}

	daemonURL := *daemonPtr
	if daemonURL == "" {
		if effRPCPort != "" {
			daemonURL = "http://127.0.0.1:" + effRPCPort
		} else {
			daemonURL = cliNet.DaemonURL
		}
	}
	if err := validateDaemonURLForMode(daemonURL, *localMainnetPtr); err != nil {
		fmt.Fprintf(os.Stderr, "[-] %v\n", err)
		os.Exit(1)
	}

	fmt.Println("==================================================")
	fmt.Println(core.NetworkWarningLine())
	fmt.Printf(" ARMAXCOIN (%s) - POST-QUANTUM CLI WALLET (ML-DSA-65)\n", core.ActiveTicker())
	fmt.Println("==================================================")
	fmt.Printf("[+] Target Network   : %s (%s, RPC: %s)\n", strings.ToUpper(activeNet.Name), activeNet.NetworkID, activeNet.RPCPort)

	if *infoPtr {
		fmt.Printf("[+] Network Profile  : %s (%s)\n", strings.ToUpper(activeNet.Name), activeNet.NetworkID)
		fmt.Printf("[+] RPC Port         : %s\n", cliNet.RPCPort)
		fmt.Printf("[+] P2P Port         : %s\n", cliNet.P2PPort)
		fmt.Printf("[+] Data Directory   : %s\n", cliNet.DataDir)
		for _, seed := range cliNet.DefaultSeeds {
			fmt.Printf("[+] Seed Peer        : %s\n", seed)
		}
		return
	}

	// Helper for authenticated HTTP GET requests (do not follow redirects so credentials and
	// loopback checks cannot be redirected to another host).
	httpGetAuth := func(endpoint string) (*http.Response, error) {
		client := &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		if err := rpcauth.SetBasicAuth(req, *rpcUserPtr, *rpcPasswordPtr); err != nil {
			return nil, err
		}
		return client.Do(req)
	}

	if *createPtr || *newAddressPtr {
		createWallet(targetWalletPath, *forcePtr)
	} else if *restoreInteractivePtr || restoreExplicit || *restorePtr != "" {
		phrase := *restorePtr
		if phrase != "" {
			fmt.Fprintln(os.Stderr, "[!] WARNING: Passing mnemonic phrase via -restore flag leaks secret keys to the process table. Use -restore-interactive instead.")
		} else {
			phrase = promptRecoveryPhrase()
		}
		restoreWallet(phrase, targetWalletPath, *forcePtr)
	} else if *balancePtr != "" || *getBalancePtr != "" {
		addr := *balancePtr
		if addr == "" {
			addr = *getBalancePtr
		}
		checkBalance(addr, daemonURL, httpGetAuth)
	} else if *addressPtr || *listAddressesPtr {
		showAddresses(targetWalletPath)
	} else if *backupPtr != "" {
		backupWallet(targetWalletPath, *backupPtr, *forcePtr)
	} else if *walletCheckPtr {
		walletCheck(targetWalletPath)
	} else if *getTxPtr != "" {
		showTransaction(*getTxPtr, daemonURL, httpGetAuth)
	} else if *rescanPtr {
		rescanWallet(targetWalletPath, daemonURL, httpGetAuth)
	} else if *mempoolPtr || *getMempoolPtr || *getMempoolInfoPtr {
		showMempool(daemonURL, httpGetAuth)
	} else {
		printUsage()
		os.Exit(2)
	}
}

func promptRecoveryPhrase() string {
	fmt.Print("Enter your 12- or 24-word recovery phrase: ")
	if term.IsTerminal(int(os.Stdin.Fd())) {
		bytePhrase, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] Failed to read recovery phrase: %v\n", err)
			os.Exit(1)
		}
		phrase := strings.TrimSpace(string(bytePhrase))
		clear(bytePhrase)
		return phrase
	}

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		fmt.Fprintf(os.Stderr, "[-] Failed to read recovery phrase from stdin: %v\n", err)
		os.Exit(1)
	}
	return strings.TrimSpace(line)
}

func printUsage() {
	fmt.Fprint(os.Stderr, `armwallet - create, inspect and back up wallets

Usage:
  armwallet -create [-wallet <FILE>]                     create a wallet with a 24-word mnemonic
  armwallet -restore-interactive [-wallet <FILE>]        restore a wallet interactively (masked prompt)
  armwallet -restore "WORDS" [-wallet <FILE>]            restore a wallet from a mnemonic (deprecated: leaks via ps)
  armwallet -address | -listaddresses [-wallet <FILE>]   show addresses in the keystore
  armwallet -walletcheck [-wallet <FILE>]                verify keystore decryption and integrity
  armwallet -backup <DEST_FILE> [-wallet <FILE>] [-force] back up the keystore safely
  armwallet -balance <ADDRESS> [-daemon <URL>]           check balance via the daemon
  armwallet -gettransaction <TXID> [-daemon <URL>]       show transaction details
  armwallet -mempool [-daemon <URL>]                     show unconfirmed transactions
  armwallet -rescan [-wallet <FILE>]                     rescan transaction history
  armwallet multisig <subcommand> ...                    air-gapped M-of-N custody (see 'armwallet multisig help')

Environment:
  ARMX_NETWORK            network profile (testnet, mainnet)
  ARMX_WALLET_PASSPHRASE  keystore passphrase (skips the prompt)
  ARMX_DATA_DIR           data directory

Examples:
  armwallet -create -wallet my.json
  armwallet -balance armx1... -daemon http://127.0.0.1:19333

Flags:
`)
	flag.PrintDefaults()
}

func getPassphrase(confirm bool) (string, error) {
	pass, err := wallet.PromptPassphrase(PassphraseEnvVar, "Enter keystore passphrase: ")
	if err != nil {
		return "", err
	}
	if confirm && os.Getenv(PassphraseEnvVar) == "" {
		pass2, err := wallet.PromptPassphrase("", "Confirm keystore passphrase: ")
		if err != nil {
			return "", err
		}
		if pass != pass2 {
			return "", fmt.Errorf("passphrases do not match")
		}
	}
	return pass, nil
}

// getNewKeystorePassphrase reads the passphrase for a keystore about to be written and applies
// the same policy as the GUI wallet manager, before any key material is generated or restored.
func getNewKeystorePassphrase() (string, error) {
	pass, err := getPassphrase(true)
	if err != nil {
		return "", err
	}
	if err := wallet.ValidateNewKeystorePassphrase(pass); err != nil {
		return "", err
	}
	return pass, nil
}

func createWallet(filePath string, force bool) {
	passphrase, err := getNewKeystorePassphrase()
	if err != nil {
		fmt.Fprintln(os.Stderr, "[-] Error:", err)
		os.Exit(1)
	}

	w, err := wallet.NewWallet()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] Failed to create wallet: %v\n", err)
		os.Exit(1)
	}
	defer w.Zeroize()

	backupPath, err := wallet.CreateNewWalletKeystore(w, passphrase, filePath, force)
	if err != nil {
		fmt.Fprintln(os.Stderr, "[-] Failed to save encrypted keystore:", err)
		os.Exit(1)
	}

	fmt.Println("\n[OK] Post-quantum wallet successfully created and secured with Argon2id + AES-256-GCM!")
	fmt.Printf("    Wallet Address     : %s\n", w.Address)
	fmt.Printf("    Public Key (Hex)   : %s...\n", w.PublicKey[:40])
	fmt.Println("--------------------------------------------------")
	fmt.Println(" 24-WORD BIP-39 RECOVERY PHRASE (DISPLAYED ONCE - SAVE SECURELY):")
	fmt.Printf("   \"%s\"\n", w.Mnemonic)
	fmt.Println("   [!] Write down these 24 words on paper and store offline! Never share them!")
	fmt.Println("--------------------------------------------------")
	if backupPath != "" {
		fmt.Printf("    [!] Previous wallet safely backed up to: %s\n", backupPath)
	}
	fmt.Printf("    Saved to           : %s (mode: 0600)\n", filePath)
}

func restoreWallet(mnemonic, filePath string, force bool) {
	passphrase, err := getNewKeystorePassphrase()
	if err != nil {
		fmt.Fprintln(os.Stderr, "[-] Error:", err)
		os.Exit(1)
	}

	w, err := wallet.WalletFromMnemonic(mnemonic, "", 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] Failed to restore wallet from mnemonic: %v\n", err)
		os.Exit(1)
	}
	defer w.Zeroize()

	backupPath, err := wallet.CreateNewWalletKeystore(w, passphrase, filePath, force)
	if err != nil {
		fmt.Fprintln(os.Stderr, "[-] Failed to save encrypted keystore:", err)
		os.Exit(1)
	}

	fmt.Println("\n[OK] Wallet successfully restored and encrypted with Argon2id!")
	fmt.Printf("    Restored Address   : %s\n", w.Address)
	if backupPath != "" {
		fmt.Printf("    [!] Previous wallet safely backed up to: %s\n", backupPath)
	}
	fmt.Printf("    Saved to           : %s\n", filePath)
}

func showAddress(filePath string) {
	showAddresses(filePath)
}

func validateDaemonURLForMode(daemonURL string, localMainnet bool) error {
	if (localMainnet || core.IsLocalMainnet()) && !rpcauth.IsLoopbackURL(daemonURL) {
		return fmt.Errorf("-local-mainnet refuses non-loopback daemon URL %q (only localhost, 127.0.0.0/8, or ::1 permitted)", rpcauth.SanitizeURL(daemonURL))
	}
	return nil
}

func fetchDaemonJSON(endpoint string, maxBytes int64, httpGet func(string) (*http.Response, error)) ([]byte, error) {
	resp, err := httpGet(endpoint)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to daemon: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read daemon response: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("daemon response exceeds maximum size limit (%d bytes)", maxBytes)
	}
	if resp.StatusCode != http.StatusOK {
		snippet := strings.TrimSpace(string(body))
		if len(snippet) > 256 {
			snippet = snippet[:256] + "..."
		}
		if snippet != "" {
			return nil, fmt.Errorf("daemon returned HTTP %d: %s", resp.StatusCode, snippet)
		}
		return nil, fmt.Errorf("daemon returned HTTP %d", resp.StatusCode)
	}

	expectedNetID := core.NetworkID()
	gotNetID := strings.TrimSpace(resp.Header.Get("X-Network-ID"))
	if gotNetID == "" {
		return nil, fmt.Errorf("network check failed: daemon did not report X-Network-ID (expected %s)", expectedNetID)
	}
	if !strings.EqualFold(gotNetID, expectedNetID) {
		return nil, fmt.Errorf("network mismatch: daemon is on %s, active network is %s", gotNetID, expectedNetID)
	}
	return body, nil
}

func validateKeystoreMetadata(ks *wallet.KeystoreFile) error {
	if ks == nil || strings.TrimSpace(ks.Address) == "" {
		return fmt.Errorf("keystore contains empty or missing address")
	}
	if ks.Version != 0 && ks.Version != wallet.KeystoreVersionV1 && ks.Version != wallet.KeystoreVersionV2 {
		return fmt.Errorf("unsupported keystore version %d", ks.Version)
	}
	if !core.ValidateAddress(ks.Address) {
		if netID, ok := core.NetworkIDForAddress(ks.Address); ok {
			return fmt.Errorf("keystore address belongs to network %s; active network is %s", netID, core.NetworkID())
		}
		return fmt.Errorf("keystore address %q is not a valid %s address", ks.Address, core.NetworkID())
	}
	if ks.Version == wallet.KeystoreVersionV2 && strings.TrimSpace(ks.Network) == "" {
		return fmt.Errorf("version 2 keystore is missing its network")
	}
	if netTag := strings.TrimSpace(ks.Network); netTag != "" {
		hrp, ok := core.AddressHRPForNetwork(netTag)
		if !ok {
			return fmt.Errorf("keystore names unknown network %q", ks.Network)
		}
		if hrp != core.ActiveAddressHRP() {
			return fmt.Errorf("keystore belongs to network %s; active network is %s", ks.Network, core.NetworkID())
		}
	}
	pubHex := strings.TrimSpace(ks.PublicKey)
	if pubHex == "" {
		if ks.Version == wallet.KeystoreVersionV2 || strings.TrimSpace(ks.Crypto.Ciphertext) != "" {
			return fmt.Errorf("keystore is missing its public key")
		}
	} else {
		derivedAddr, err := wallet.AddressFromPubKeyHex(pubHex)
		if err != nil || !core.MatchAddress(ks.Address, derivedAddr) {
			return fmt.Errorf("keystore metadata mismatch: address %s does not match public key", ks.Address)
		}
	}
	return nil
}

func readBoundedKeystoreFile(filePath string) ([]byte, error) {
	fi, err := os.Stat(filePath)
	if err != nil {
		return nil, err
	}
	if fi.Size() > wallet.MaxKeystoreFileSize {
		return nil, fmt.Errorf("keystore file size (%d bytes) exceeds maximum allowable limit (%d bytes)", fi.Size(), wallet.MaxKeystoreFileSize)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, wallet.MaxKeystoreFileSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > wallet.MaxKeystoreFileSize {
		return nil, fmt.Errorf("keystore file exceeds maximum limit (%d bytes)", wallet.MaxKeystoreFileSize)
	}
	return data, nil
}

func showAddresses(filePath string) {
	data, err := readBoundedKeystoreFile(filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] Cannot read keystore file '%s': %v\n", filePath, err)
		os.Exit(1)
	}

	var ks wallet.KeystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		fmt.Fprintln(os.Stderr, "[-] Invalid keystore file format:", err)
		os.Exit(1)
	}
	if err := validateKeystoreMetadata(&ks); err != nil {
		fmt.Fprintf(os.Stderr, "[-] Keystore integrity error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("==================================================")
	fmt.Println(" WALLET KEYSTORE ADDRESSES:")
	fmt.Println("==================================================")
	fmt.Printf("  Address #1 (Active) : %s\n", ks.Address)
	if len(ks.PublicKey) >= 48 {
		fmt.Printf("  Public Key (ML-DSA) : %s...\n", ks.PublicKey[:48])
	}
	fmt.Printf("  Keystore File       : %s\n", filePath)
	fmt.Println("==================================================")
}

func backupWallet(sourcePath, destPath string, force bool) {
	if err := backupWalletErr(sourcePath, destPath, force); err != nil {
		fmt.Fprintf(os.Stderr, "[-] %v\n", err)
		os.Exit(1)
	}
}

func backupWalletErr(sourcePath, destPath string, force bool) error {
	if strings.TrimSpace(destPath) == "" {
		return fmt.Errorf("backup destination path cannot be empty")
	}
	srcInfo, err := os.Stat(sourcePath)
	if err != nil {
		return fmt.Errorf("failed to stat wallet keystore '%s': %w", sourcePath, err)
	}
	if srcInfo.IsDir() {
		return fmt.Errorf("source keystore '%s' is a directory", sourcePath)
	}
	destInfo, statErr := os.Stat(destPath)
	if statErr == nil {
		if destInfo.IsDir() {
			return fmt.Errorf("backup destination '%s' is a directory", destPath)
		}
		if os.SameFile(srcInfo, destInfo) {
			return fmt.Errorf("refusing to backup keystore onto itself ('%s')", destPath)
		}
		if !force {
			return fmt.Errorf("backup destination '%s' already exists (use -force to overwrite)", destPath)
		}
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("cannot inspect backup destination '%s': %w", destPath, statErr)
	}

	data, err := readBoundedKeystoreFile(sourcePath)
	if err != nil {
		return fmt.Errorf("failed to read wallet keystore '%s': %w", sourcePath, err)
	}

	// Validate source is valid keystore JSON without exposing secrets
	var ks wallet.KeystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		return fmt.Errorf("refusing to backup corrupted keystore file '%s': %w", sourcePath, err)
	}
	if err := validateKeystoreMetadata(&ks); err != nil {
		return fmt.Errorf("refusing to backup invalid keystore file '%s': %w", sourcePath, err)
	}

	destDir := filepath.Dir(destPath)
	if destDir != "" && destDir != "." {
		if err := os.MkdirAll(destDir, 0700); err != nil {
			return fmt.Errorf("cannot create target backup directory '%s': %w", destDir, err)
		}
	}

	// Commit via a synced temporary file: a backup must never replace an
	// existing good copy with partial ciphertext after an interruption.
	tmp, err := os.CreateTemp(destDir, ".wallet-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("backup failed: could not create temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("backup failed: could not secure temporary file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("backup failed: could not write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("backup failed: could not sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("backup failed: could not close temporary file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("backup failed: could not write to destination file '%s': %w", destPath, err)
	}
	tmpPath = ""
	if err := os.Chmod(destPath, 0600); err != nil {
		return fmt.Errorf("backup failed: could not secure destination file '%s': %w", destPath, err)
	}

	fmt.Println("==================================================")
	fmt.Println(" WALLET BACKUP SUCCESSFUL:")
	fmt.Println("==================================================")
	fmt.Printf("  Source Keystore     : %s\n", sourcePath)
	fmt.Printf("  Target Destination  : %s (mode: 0600)\n", destPath)
	fmt.Printf("  Wallet Address      : %s\n", ks.Address)
	fmt.Println("  [OK] Encrypted wallet backup completed securely.")
	fmt.Println("==================================================")
	return nil
}

func walletCheck(filePath string) {
	passphrase, err := wallet.PromptPassphrase(PassphraseEnvVar, "Enter keystore passphrase to verify integrity: ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "[-] Passphrase prompt error:", err)
		os.Exit(1)
	}

	w, err := wallet.DecryptAndLoadKeystore(passphrase, filePath)
	if err != nil {
		fmt.Println("==================================================")
		fmt.Fprintf(os.Stderr, "[-] WALLET INTEGRITY CHECK FAILED: %v\n", err)
		fmt.Println("==================================================")
		os.Exit(1)
	}
	defer w.Zeroize()

	if !core.ValidateAddress(w.Address) {
		fmt.Fprintln(os.Stderr, "[-] Wallet integrity check failed: stored address is not valid Bech32")
		os.Exit(1)
	}

	fmt.Println("==================================================")
	fmt.Println(" WALLET INTEGRITY CHECK PASSED:")
	fmt.Println("==================================================")
	fmt.Printf("  Wallet File         : %s\n", filePath)
	fmt.Printf("  Wallet Address      : %s\n", w.Address)
	fmt.Println("  Key Scheme          : ML-DSA-65 (NIST FIPS 204 Post-Quantum)")
	fmt.Println("  Encryption          : Argon2id + AES-256-GCM (Authenticated)")
	fmt.Println("  Status              : Healthy and consistent. Ready for transactions.")
	fmt.Println("==================================================")
}

func showTransaction(txid string, daemonURL string, httpGet func(string) (*http.Response, error)) {
	if err := showTransactionErr(txid, daemonURL, httpGet); err != nil {
		fmt.Fprintf(os.Stderr, "[-] %v\n", err)
		os.Exit(1)
	}
}

func showTransactionErr(txid string, daemonURL string, httpGet func(string) (*http.Response, error)) error {
	cleanTxid := strings.TrimSpace(txid)
	fmt.Printf("[~] Querying transaction %s from daemon %s...\n", cleanTxid, rpcauth.SanitizeURL(daemonURL))
	body, err := fetchDaemonJSON(fmt.Sprintf("%s/tx?hash=%s", daemonURL, url.QueryEscape(cleanTxid)), maxRPCResponseBytes, httpGet)
	if err != nil {
		return fmt.Errorf("failed to query transaction '%s': %w", cleanTxid, err)
	}

	var res struct {
		Status        string           `json:"status"`
		BlockIndex    int              `json:"block_index"`
		BlockHash     string           `json:"block_hash"`
		Confirmations int              `json:"confirmations"`
		Timestamp     int64            `json:"timestamp"`
		Tx            core.Transaction `json:"tx"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		fmt.Printf("[OK] Raw Transaction Data:\n%s\n", string(body))
		return nil
	}

	netID := core.NetworkID()
	fmt.Println("==================================================")
	fmt.Println(" ARMAX TRANSACTION DETAILS:")
	fmt.Println("==================================================")
	fmt.Printf("  TXID / Hash    : %s\n", cleanTxid)
	fmt.Printf("  Status         : %s (%d confirmations)\n", strings.ToUpper(res.Status), res.Confirmations)
	fmt.Printf("  Block Index    : #%d (Hash: %s)\n", res.BlockIndex, res.BlockHash)
	fmt.Printf("  Sender         : %s\n", res.Tx.Sender)
	fmt.Printf("  Recipient      : %s\n", res.Tx.Recipient)
	fmt.Printf("  Amount         : %s (%d Armoids)\n", core.FormatAmountWithTicker(res.Tx.Amount, netID), res.Tx.Amount)
	fmt.Printf("  Miner Fee      : %s (%d Armoids)\n", core.FormatAmountWithTicker(res.Tx.Fee, netID), res.Tx.Fee)
	fmt.Printf("  Nonce          : #%d\n", res.Tx.Nonce)
	fmt.Printf("  Size           : %d bytes (ML-DSA-65)\n", res.Tx.Size())
	fmt.Println("==================================================")
	return nil
}

func rescanWallet(filePath string, daemonURL string, httpGet func(string) (*http.Response, error)) {
	if err := rescanWalletErr(filePath, daemonURL, httpGet); err != nil {
		fmt.Fprintf(os.Stderr, "[-] %v\n", err)
		os.Exit(1)
	}
}

func rescanWalletErr(filePath string, daemonURL string, httpGet func(string) (*http.Response, error)) error {
	data, err := readBoundedKeystoreFile(filePath)
	if err != nil {
		return fmt.Errorf("cannot read keystore file '%s': %w", filePath, err)
	}
	var ks wallet.KeystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		return fmt.Errorf("invalid keystore file format: %w", err)
	}
	if err := validateKeystoreMetadata(&ks); err != nil {
		return fmt.Errorf("keystore integrity error: %w", err)
	}

	fmt.Printf("[~] Rescanning transactions for wallet address: %s...\n", ks.Address)
	type txHistoryRecord struct {
		BlockIndex int              `json:"block_index"`
		Timestamp  int64            `json:"timestamp"`
		Status     string           `json:"status"`
		Tx         core.Transaction `json:"tx"`
	}
	type pagedHistoryResponse struct {
		Records          []txHistoryRecord `json:"records"`
		ChainHeight      int               `json:"chain_height"`
		ScannedFrom      int               `json:"scanned_from"`
		ScannedTo        int               `json:"scanned_to"`
		NextCursorHeight int               `json:"next_cursor_height"`
		HasMore          bool              `json:"has_more"`
	}

	var txs []core.Transaction
	seenHashes := make(map[string]struct{})
	appendUnique := func(tx core.Transaction) {
		h := tx.HashHex()
		if _, dup := seenHashes[h]; dup {
			return
		}
		seenHashes[h] = struct{}{}
		txs = append(txs, tx)
	}

	baseEndpoint := fmt.Sprintf("%s/history?address=%s&format=paged&limit=250&batch_blocks=2000", daemonURL, url.QueryEscape(ks.Address))
	body, err := fetchDaemonJSON(baseEndpoint, maxRPCResponseBytes, httpGet)
	if err != nil {
		return fmt.Errorf("failed to query transaction history: %w", err)
	}

	trimmed := strings.TrimSpace(string(body))
	var windowWarning string
	if strings.HasPrefix(trimmed, "[") {
		var records []txHistoryRecord
		if err := json.Unmarshal(body, &records); err != nil {
			return fmt.Errorf("failed to parse history response: %w", err)
		}
		for _, rec := range records {
			appendUnique(rec.Tx)
		}
		windowWarning = "[!] Note: daemon returned non-paged /history (bounded to recent ~2,000 blocks / 100 txs); older transactions may not be shown."
	} else if strings.HasPrefix(trimmed, "{") {
		var rawObj map[string]json.RawMessage
		if err := json.Unmarshal(body, &rawObj); err != nil {
			return fmt.Errorf("failed to parse history response: %w", err)
		}
		if _, isPaged := rawObj["records"]; isPaged {
			prevCursor := -1
			for pageNum := 0; pageNum < maxRescanPages; pageNum++ {
				var page pagedHistoryResponse
				if err := json.Unmarshal(body, &page); err != nil {
					return fmt.Errorf("failed to parse paged history response: %w", err)
				}
				for _, rec := range page.Records {
					if len(txs) >= maxRescanRecords {
						windowWarning = fmt.Sprintf("[!] Warning: rescan reached client display cap (%d txs at height #%d); older transactions omitted.", maxRescanRecords, page.ScannedTo)
						break
					}
					appendUnique(rec.Tx)
				}
				if windowWarning != "" || !page.HasMore || page.NextCursorHeight < 0 {
					break
				}
				if prevCursor >= 0 && page.NextCursorHeight >= prevCursor {
					windowWarning = fmt.Sprintf("[!] Warning: rescan stopped at height #%d due to non-advancing cursor; older transactions may be omitted.", page.ScannedTo)
					break
				}
				if pageNum+1 >= maxRescanPages {
					windowWarning = fmt.Sprintf("[!] Warning: rescan reached page limit (%d pages, stopped at height #%d); older transactions may be omitted.", maxRescanPages, page.ScannedTo)
					break
				}
				prevCursor = page.NextCursorHeight
				nextURL := fmt.Sprintf("%s&cursor_height=%d", baseEndpoint, page.NextCursorHeight)
				body, err = fetchDaemonJSON(nextURL, maxRPCResponseBytes, httpGet)
				if err != nil {
					return fmt.Errorf("failed to query transaction history page %d: %w", pageNum+2, err)
				}
			}
		} else if _, isLegacy := rawObj["transactions"]; isLegacy {
			var legacyResp struct {
				Address      string             `json:"address"`
				Transactions []core.Transaction `json:"transactions"`
			}
			if err := json.Unmarshal(body, &legacyResp); err != nil {
				return fmt.Errorf("failed to parse legacy history response: %w", err)
			}
			for _, tx := range legacyResp.Transactions {
				appendUnique(tx)
			}
			windowWarning = "[!] Note: daemon returned non-paged /history (bounded to recent ~2,000 blocks / 100 txs); older transactions may not be shown."
		} else {
			return fmt.Errorf("failed to parse history response: unexpected JSON object")
		}
	} else {
		return fmt.Errorf("failed to parse history response: unexpected payload")
	}

	netID := core.NetworkID()
	fmt.Println("==================================================")
	fmt.Printf(" RESCAN RESULTS FOR %s (%d txs found):\n", ks.Address, len(txs))
	fmt.Println("==================================================")
	for i, tx := range txs {
		role := "Received"
		if tx.Sender == "SYSTEM" || tx.Sender == "COINBASE" {
			role = "Mined"
		} else if core.MatchAddress(tx.Sender, ks.Address) {
			role = "Sent"
		}
		fmt.Printf("  [%d] %s: %s | Nonce #%d | Fee: %d Armoids | TXID: %s\n",
			i+1, role, core.FormatAmountWithTicker(tx.Amount, netID), tx.Nonce, tx.Fee, tx.HashHex())
	}
	if len(txs) == 0 {
		fmt.Println("  (no transactions recorded yet for this address)")
	}
	if windowWarning != "" {
		fmt.Println(windowWarning)
	}
	fmt.Println("==================================================")
	return nil
}

func checkBalance(address string, daemonURL string, httpGet func(string) (*http.Response, error)) {
	if err := checkBalanceErr(address, daemonURL, httpGet); err != nil {
		fmt.Fprintf(os.Stderr, "[-] %v\n", err)
		os.Exit(1)
	}
}

func checkBalanceErr(address string, daemonURL string, httpGet func(string) (*http.Response, error)) error {
	fmt.Printf("[~] Connecting to daemon %s for address: %s...\n", rpcauth.SanitizeURL(daemonURL), address)
	body, err := fetchDaemonJSON(daemonURL+"/balance?address="+url.QueryEscape(address), maxBalanceResponseBytes, httpGet)
	if err != nil {
		return fmt.Errorf("balance query failed (ensure armcoind is running): %w", err)
	}

	var result struct {
		Address          string `json:"address"`
		Balance          int64  `json:"balance"`
		PendingBalance   int64  `json:"pending_balance"`
		ImmatureBalance  int64  `json:"immature_balance"`
		SpendableBalance int64  `json:"spendable_balance"`
		CoinbaseMaturity int    `json:"coinbase_maturity"`
		Nonce            int64  `json:"nonce"`
		PendingNonce     int64  `json:"pending_nonce"`
		NextNonce        int64  `json:"next_nonce"`
	}

	if err := json.Unmarshal(body, &result); err != nil {
		fmt.Printf("[OK] Raw response:\n%s\n", string(body))
		return nil
	}

	nextNonce := result.NextNonce
	if nextNonce <= 0 {
		nextNonce = result.PendingNonce + 1
	}

	netID := core.NetworkID()
	fmt.Println("\n==================================================")
	fmt.Println(" ARMAX ACCOUNT DETAILS:")
	fmt.Println("==================================================")
	fmt.Printf("  Wallet Address    : %s\n", result.Address)
	if result.ImmatureBalance > 0 {
		fmt.Printf("  Spendable Balance : %s (%d Armoids)\n", core.FormatAmountWithTicker(result.SpendableBalance, netID), result.SpendableBalance)
		fmt.Printf("  Immature Rewards  : %s (%d Armoids) [< %d block confirmations]\n", core.FormatAmountWithTicker(result.ImmatureBalance, netID), result.ImmatureBalance, result.CoinbaseMaturity)
		fmt.Printf("  Total Confirmed   : %s (%d Armoids)\n", core.FormatAmountWithTicker(result.Balance, netID), result.Balance)
	} else {
		fmt.Printf("  Confirmed Balance : %s (%d Armoids)\n", core.FormatAmountWithTicker(result.Balance, netID), result.Balance)
		fmt.Printf("  Available Balance : %s (%d Armoids) [after pending mempool txs]\n", core.FormatAmountWithTicker(result.PendingBalance, netID), result.PendingBalance)
	}
	fmt.Printf("  Account Nonce     : #%d (Pending Nonce: #%d, Next TX Nonce: #%d)\n", result.Nonce, result.PendingNonce, nextNonce)
	fmt.Printf("  Query Timestamp   : %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Println("==================================================")
	return nil
}

func showMempool(daemonURL string, httpGet func(string) (*http.Response, error)) {
	if err := showMempoolErr(daemonURL, httpGet); err != nil {
		fmt.Fprintf(os.Stderr, "[-] %v\n", err)
		os.Exit(1)
	}
}

func showMempoolErr(daemonURL string, httpGet func(string) (*http.Response, error)) error {
	fmt.Printf("[~] Querying mempool queue from daemon %s...\n", rpcauth.SanitizeURL(daemonURL))
	body, err := fetchDaemonJSON(daemonURL+"/mempool", maxRPCResponseBytes, httpGet)
	if err != nil {
		return fmt.Errorf("failed to retrieve mempool from daemon: %w", err)
	}

	var txs []core.Transaction
	if errArr := json.Unmarshal(body, &txs); errArr != nil {
		var mp struct {
			Transactions []core.Transaction `json:"transactions"`
		}
		if errObj := json.Unmarshal(body, &mp); errObj != nil {
			return fmt.Errorf("failed to parse mempool response: %w", errObj)
		}
		txs = mp.Transactions
	}

	totalBytes := 0
	for _, tx := range txs {
		totalBytes += tx.Size()
	}

	fmt.Println("==================================================")
	fmt.Println(" ARMAX MEMPOOL TRANSACTION QUEUE:")
	fmt.Println("==================================================")
	fmt.Printf("  Mempool Size    : %d unconfirmed transactions\n", len(txs))
	fmt.Printf("  Total Memory    : %d bytes (%.2f KB)\n", totalBytes, float64(totalBytes)/1024.0)
	fmt.Println("--------------------------------------------------")
	for i, tx := range txs {
		fmt.Printf("  [%d] TXID : %s\n", i+1, tx.HashHex())
		fmt.Printf("      From : %s\n", tx.Sender)
		fmt.Printf("      To   : %s\n", tx.Recipient)
		fmt.Printf("      Amt  : %s | Fee: %s | Nonce #%d | Size: %d bytes\n",
			core.FormatArmxDecimal(tx.Amount), core.FormatArmxDecimal(tx.Fee), tx.Nonce, tx.Size())
	}
	if len(txs) == 0 {
		fmt.Println("  (mempool queue is currently empty - 0 pending transactions)")
	}
	fmt.Println("==================================================")
	return nil
}
