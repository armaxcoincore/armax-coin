package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/core/pqsig"
	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
	"github.com/armaxcoincore/armax-coin/wallet"
)

const (
	defaultWaitTimeout  = 10 * time.Minute
	defaultWaitInterval = 3 * time.Second
	maxWaitBodyBytes    = 4 << 20
	maxWaitNotFound     = 2
)

var placeholderSigHex = strings.Repeat("0", 2*pqsig.SignatureSize)

type BalanceResponse struct {
	Address          string `json:"address"`
	Balance          int64  `json:"balance"`
	PendingBalance   int64  `json:"pending_balance"`
	ImmatureBalance  int64  `json:"immature_balance"`
	SpendableBalance int64  `json:"spendable_balance"`
	Nonce            int64  `json:"nonce"`
	PendingNonce     int64  `json:"pending_nonce"`
	NextNonce        int64  `json:"next_nonce"` // Unambiguous next transaction nonce
}

// exitError reports a fatal error and exits 1. In -json mode the error is a
// JSON object on stdout so scripts can parse it; otherwise it is a "[-]" line on stderr.
func queryNextBlockHeight(getFn func(string) (*http.Response, error), daemonURL, expectedNetID string) int {
	stResp, stErr := getFn(daemonURL + "/stats")
	if stErr != nil {
		return 0
	}
	defer stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK {
		return 0
	}
	if stNet := strings.TrimSpace(stResp.Header.Get("X-Network-ID")); stNet != "" && !strings.EqualFold(stNet, expectedNetID) {
		return 0
	}
	var st struct {
		Height int `json:"height"`
	}
	if json.NewDecoder(io.LimitReader(stResp.Body, 1<<20)).Decode(&st) == nil && st.Height >= 0 {
		return st.Height + 1
	}
	return 0
}

func exitError(jsonMode bool, msg string) {
	if jsonMode {
		out, _ := json.Marshal(map[string]interface{}{"status": "error", "error": msg})
		fmt.Println(string(out))
	} else {
		fmt.Fprintln(os.Stderr, "[-] "+msg)
	}
	os.Exit(1)
}

// sendNetworkLabel returns the network badge and ticker shown in send summaries, for example
// "TESTNET (tARMX)", so the operator sees which network and coin a payment uses.
func sendNetworkLabel(netID string) string {
	return core.NetworkBadgeForNetworkID(netID) + " (" + core.TickerForNetworkID(netID) + ")"
}

// amountText formats Armoids exactly (no float rounding) with the active network's ticker.
func amountText(armoids int64) string {
	return core.FormatAmountWithTicker(armoids, core.GetActiveNetwork().NetworkID)
}

func validateDaemonURLForMode(daemonURL string, localMainnet bool) error {
	if (localMainnet || core.IsLocalMainnet()) && !rpcauth.IsLoopbackURL(daemonURL) {
		return fmt.Errorf("-local-mainnet refuses non-loopback daemon URL %q (only localhost, 127.0.0.0/8, or ::1 permitted)", rpcauth.SanitizeURL(daemonURL))
	}
	return nil
}

// readKeystorePublicMetadata loads unencrypted address and public key metadata from a keystore
// file within MaxKeystoreFileSize so pre-unlock checks (self-transfer, -dry-run) never touch
// private key material.
func readKeystorePublicMetadata(filePath string) (*wallet.KeystoreFile, error) {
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
	var ks wallet.KeystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		return nil, fmt.Errorf("invalid keystore JSON format: %w", err)
	}
	if strings.TrimSpace(ks.Address) == "" {
		return nil, fmt.Errorf("keystore integrity failure: missing stored address")
	}
	if strings.TrimSpace(ks.PublicKey) == "" {
		return nil, fmt.Errorf("keystore integrity failure: missing stored public key")
	}
	return &ks, nil
}

// measureStandardTxEffectiveSize returns the canonical effective size of an unsigned standard
// transaction using a zero-byte ML-DSA-65 placeholder signature (without signing).
func measureStandardTxEffectiveSize(tx core.Transaction, nextHeight int) int {
	tx.SigAlg = pqsig.SigAlgMLDSA65
	tx.Signature = placeholderSigHex
	tx.InvalidateCache()
	return core.FeeEffectiveTxSize(&tx, nextHeight)
}

func confirmBroadcast(r io.Reader, w io.Writer, activeNet core.NetworkProfile, sender, recipient string, amount, fee, nonce int64) error {
	netLabel := sendNetworkLabel(activeNet.NetworkID)
	fmt.Fprintln(w, "==================================================")
	fmt.Fprintln(w, " CONFIRM TRANSACTION BEFORE BROADCAST:")
	fmt.Fprintln(w, "==================================================")
	fmt.Fprintf(w, "  Network     : %s\n", netLabel)
	fmt.Fprintf(w, "  Sender      : %s\n", sender)
	fmt.Fprintf(w, "  Recipient   : %s\n", recipient)
	fmt.Fprintf(w, "  Amount      : %s (%d Armoids)\n", core.FormatAmountWithTicker(amount, activeNet.NetworkID), amount)
	fmt.Fprintf(w, "  Miner Fee   : %s (%d Armoids)\n", core.FormatAmountWithTicker(fee, activeNet.NetworkID), fee)
	fmt.Fprintf(w, "  Total Spend : %s (%d Armoids)\n", core.FormatAmountWithTicker(amount+fee, activeNet.NetworkID), amount+fee)
	fmt.Fprintf(w, "  Nonce       : #%d\n", nonce)
	fmt.Fprintln(w, "==================================================")
	fmt.Fprint(w, "Type 'send' to sign and broadcast this transaction: ")
	line, _ := bufio.NewReader(r).ReadString('\n')
	if strings.TrimSpace(line) != "send" {
		return fmt.Errorf("transaction cancelled before signing")
	}
	return nil
}

func waitForConfirmation(txHash, daemonURL, expectedNetID string, timeout, interval time.Duration, jsonMode bool, httpGet func(string) (*http.Response, error)) error {
	if timeout <= 0 {
		return fmt.Errorf("wait timeout must be greater than 0")
	}
	if interval <= 0 {
		interval = defaultWaitInterval
	}
	waitStart := time.Now()
	deadline := waitStart.Add(timeout)
	if !jsonMode {
		fmt.Printf("[~] Waiting for transaction %s to be included in block (timeout: %s)...\n", txHash, timeout)
	}
	endpoint := fmt.Sprintf("%s/tx?hash=%s", daemonURL, url.QueryEscape(txHash))
	notFoundCount := 0
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("timed out after %s waiting for transaction %s confirmation", timeout, txHash)
		}
		sleepDur := interval
		if sleepDur > remaining {
			sleepDur = remaining
		}
		time.Sleep(sleepDur)

		checkResp, err := httpGet(endpoint)
		if err != nil {
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out after %s waiting for transaction %s confirmation (last error: %v)", timeout, txHash, err)
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(checkResp.Body, maxWaitBodyBytes+1))
		checkResp.Body.Close()
		if readErr != nil {
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out after %s waiting for transaction %s confirmation (read error: %v)", timeout, txHash, readErr)
			}
			continue
		}
		if int64(len(data)) > maxWaitBodyBytes {
			return fmt.Errorf("daemon /tx response during -wait exceeded maximum size (%d bytes)", maxWaitBodyBytes)
		}
		gotNet := strings.TrimSpace(checkResp.Header.Get("X-Network-ID"))
		if gotNet == "" {
			return fmt.Errorf("network check failed during -wait: daemon did not report X-Network-ID (expected %s)", expectedNetID)
		}
		if !strings.EqualFold(gotNet, expectedNetID) {
			return fmt.Errorf("network mismatch during -wait: daemon is on %s, expected %s", gotNet, expectedNetID)
		}
		if checkResp.StatusCode == http.StatusNotFound {
			notFoundCount++
			if notFoundCount >= maxWaitNotFound {
				return fmt.Errorf("transaction %s was not found in mempool or chain (evicted or dropped)", txHash)
			}
			continue
		}
		if checkResp.StatusCode == http.StatusOK {
			notFoundCount = 0
			var res struct {
				Status        string `json:"status"`
				BlockIndex    int    `json:"block_index"`
				Confirmations int    `json:"confirmations"`
			}
			if json.Unmarshal(data, &res) == nil {
				if res.Status == "confirmed" && res.Confirmations >= 1 {
					if !jsonMode {
						elapsed := int(time.Since(waitStart).Seconds())
						fmt.Printf("[%s] [OK] Transaction mined into Block #%d (%d confirmation(s), %ds)!\n",
							time.Now().Format("15:04:05"), res.BlockIndex, res.Confirmations, elapsed)
					}
					return nil
				}
				if strings.EqualFold(res.Status, "rejected") || strings.EqualFold(res.Status, "evicted") {
					return fmt.Errorf("transaction %s was %s before confirmation", txHash, res.Status)
				}
			}
		}
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `armsend - send coins and query transactions

Usage:
  armsend -to <ADDRESS> -amount <DECIMAL> [-fee <DECIMAL>] [-wallet <FILE>] [-yes]
  armsend -to <ADDRESS> -amount-armoids <N> [-fee-armoids <N>] [-wallet <FILE>] [-yes]
  armsend -mempool | -decode <TXID> | -confirmations <TXID> | -estimatefee | -info | -version

Sending:    -to, -amount, -amount-armoids, -fee, -fee-armoids, -dry-run, -yes, -wait, -wait-timeout
Connection: -network, -local-mainnet, -daemon, -rpcport, -p2pport, -rpcuser, -rpcpassword, -datadir
Output:     -json (machine-readable; errors are JSON objects on stdout)

Environment:
  ARMX_NETWORK            network profile (testnet, mainnet)
  ARMX_WALLET_PASSPHRASE  keystore passphrase (skips the prompt)
  ARMX_DATA_DIR           data directory

Examples:
  armsend -to armx1... -amount 10.5
  armsend -to armx1... -amount 10.5 -dry-run
  armsend -to armx1... -amount 10.5 -yes
  armsend -mempool
  armsend -decode <TXID>

Flags:
`)
	flag.PrintDefaults()
}

func main() {
	flag.Usage = printUsage
	networkPtr := flag.String("network", "testnet", "Network profile (testnet, mainnet) [L1-3, L4-1]")
	localMainnetPtr := flag.Bool("local-mainnet", false, "Enable strictly local, isolated Mainnet mode (loopback only, no public seeds) [L4-1]")
	toPtr := flag.String("to", "", "Recipient wallet address (required, Bech32 armx1...)")
	amountPtr := flag.String("amount", "", "Amount to send in whole coins, decimal (e.g. '10.5')")
	amountArmxPtr := flag.String("amount-armx", "", "Amount to send in whole coins, decimal (deprecated alias for -amount)")
	amountArmoidsPtr := flag.Int64("amount-armoids", 0, "Amount to send in base units (Armoids, 1 coin = 10^8 Armoids)")
	feePtr := flag.String("fee", "", "Transaction miner fee in whole coins, decimal (e.g. '0.0001', default: auto)")
	feeArmoidsPtr := flag.Int64("fee-armoids", 0, "Transaction miner fee in Armoids (default: 0 = automatic minimum fee)")
	walletFilePtr := flag.String("wallet", "wallet.json", "Encrypted wallet keystore file path")
	filePtr := flag.String("file", "", "Encrypted wallet keystore file path (deprecated alias for -wallet)")
	daemonPtr := flag.String("daemon", "", "RPC daemon node URL (default: profile port)")
	rpcUserPtr := flag.String("rpcuser", os.Getenv("ARMX_RPC_USER"), "Username for RPC authentication (or ARMX_RPC_USER)")
	rpcPasswordPtr := flag.String("rpcpassword", os.Getenv("ARMX_RPC_PASSWORD"), "Password for RPC authentication (prefer ARMX_RPC_PASSWORD env var)")
	dryRunPtr := flag.Bool("dry-run", false, "Validate transaction parameters and balance without signing or broadcasting to network")
	yesPtr := flag.Bool("yes", false, "Skip interactive confirmation prompt before signing and broadcasting")
	estimateFeePtr := flag.Bool("estimatefee", false, "Calculate and display estimated minimum transaction fee")
	mempoolPtr := flag.Bool("mempool", false, "Display unconfirmed transactions waiting in daemon mempool")
	getMempoolInfoPtr := flag.Bool("getmempoolinfo", false, "Display unconfirmed transactions waiting in daemon mempool (deprecated alias for -mempool)")
	decodePtr := flag.String("decode", "", "Query and decode details of a transaction by TXID")
	confirmationsPtr := flag.String("confirmations", "", "Query confirmation count for a given transaction TXID")
	waitPtr := flag.Bool("wait", false, "Wait until transaction is included in a block with at least 1 confirmation")
	waitTimeoutPtr := flag.Duration("wait-timeout", defaultWaitTimeout, "Maximum time to wait for confirmation when -wait is set")
	jsonPtr := flag.Bool("json", false, "Output results in JSON format for scripting and automation")
	portPtr := flag.String("port", "", "RPC Daemon port (deprecated: use -rpcport)")
	rpcPortPtr := flag.String("rpcport", "", "RPC Daemon port (overrides default)")
	p2pPortPtr := flag.String("p2p", "", "P2P port (deprecated: use -p2pport)")
	p2pPortNewPtr := flag.String("p2pport", "", "P2P port (overrides default)")
	dataDirPtr := flag.String("datadir", "", "Custom data directory")
	infoPtr := flag.Bool("info", false, "Display active network profile configuration and exit [L3-8]")
	versionPtr := flag.Bool("version", false, "Display software release version and exit [L4-4]")
	flag.Parse()

	if *versionPtr {
		fmt.Printf("armsend v%s\n", core.Version)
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
		"amount-armx":    "amount",
		"getmempoolinfo": "mempool",
		"file":           "wallet",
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

	walletExplicit := false
	amountArmoidsSet := false
	feeArmoidsSet := false
	feeSet := false
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "wallet", "file":
			walletExplicit = true
		case "amount-armoids":
			amountArmoidsSet = true
		case "fee-armoids":
			feeArmoidsSet = true
		case "fee":
			feeSet = true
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
		exitError(*jsonPtr, "regtest profile cannot be selected without explicit flag '-network regtest'")
	}
	if *localMainnetPtr {
		core.EnableLocalMainnet()
		if !isExplicit || strings.EqualFold(netChoice, "mainnet") {
			netChoice = "mainnet"
		} else {
			exitError(*jsonPtr, fmt.Sprintf("-local-mainnet cannot be combined with network '%s' (mainnet required)", netChoice))
		}
	}

	cliNet, err := core.ResolveCLINetwork(netChoice)
	if err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Invalid network profile '%s': %v", netChoice, err))
	}
	if err := core.SetNetwork(netChoice); err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Failed to set network profile '%s': %v", netChoice, err))
	}
	activeNet := core.GetActiveNetwork()

	var targetWalletFile string
	if walletExplicit {
		targetWalletFile = *walletFilePtr
		if *filePtr != "" {
			targetWalletFile = *filePtr
		}
	} else {
		targetWalletFile = wallet.GetDefaultWalletPathForNetwork(netChoice)
	}

	if !*jsonPtr {
		fmt.Println("==================================================")
		fmt.Println(core.NetworkWarningLine())
		fmt.Println("==================================================")
	}

	if *infoPtr {
		fmt.Printf("[+] Network Profile  : %s (%s)\n", strings.ToUpper(activeNet.Name), activeNet.NetworkID)
		rpcP := cliNet.RPCPort
		if effRPCPort != "" {
			rpcP = effRPCPort
		}
		p2pP := cliNet.P2PPort
		if effP2PPort != "" {
			p2pP = effP2PPort
		}
		fmt.Printf("[+] RPC Port         : %s\n", rpcP)
		fmt.Printf("[+] P2P Port         : %s\n", p2pP)
		fmt.Printf("[+] Data Directory   : %s\n", cliNet.DataDir)
		for _, seed := range cliNet.DefaultSeeds {
			fmt.Printf("[+] Seed Peer        : %s\n", seed)
		}
		return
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
		exitError(*jsonPtr, err.Error())
	}

	// Helper function for authenticated HTTP GET requests (redirects disabled so credentials and
	// loopback checks cannot be forwarded to another host).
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

	// Helper function for authenticated HTTP POST requests (redirects disabled).
	httpPostAuth := func(endpoint string, contentType string, body io.Reader) (*http.Response, error) {
		client := &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", contentType)
		if err := rpcauth.SetBasicAuth(req, *rpcUserPtr, *rpcPasswordPtr); err != nil {
			return nil, err
		}
		return client.Do(req)
	}

	// 1. Transaction Decoding Mode
	if *decodePtr != "" {
		txid := strings.TrimSpace(*decodePtr)
		resp, err := httpGetAuth(fmt.Sprintf("%s/tx?hash=%s", daemonURL, url.QueryEscape(txid)))
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Failed to query transaction from daemon: %v", err))
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if resp.StatusCode != http.StatusOK {
			exitError(*jsonPtr, fmt.Sprintf("Transaction '%s' not found (HTTP %d)", txid, resp.StatusCode))
		}
		if *jsonPtr {
			fmt.Println(string(data))
			return
		}
		var txInfo struct {
			Status        string           `json:"status"`
			BlockIndex    int              `json:"block_index"`
			BlockHash     string           `json:"block_hash"`
			Confirmations int              `json:"confirmations"`
			Timestamp     int64            `json:"timestamp"`
			Tx            core.Transaction `json:"tx"`
		}
		if err := json.Unmarshal(data, &txInfo); err != nil {
			fmt.Printf("[OK] Raw Transaction Data:\n%s\n", string(data))
			return
		}
		fmt.Println("==================================================")
		fmt.Println(" ARMAX TRANSACTION DETAILS:")
		fmt.Println("==================================================")
		fmt.Printf("  TXID / Hash    : %s\n", txid)
		fmt.Printf("  Status         : %s (%d confirmations)\n", strings.ToUpper(txInfo.Status), txInfo.Confirmations)
		fmt.Printf("  Block Index    : #%d (Hash: %s)\n", txInfo.BlockIndex, txInfo.BlockHash)
		fmt.Printf("  Sender         : %s\n", txInfo.Tx.Sender)
		fmt.Printf("  Recipient      : %s\n", txInfo.Tx.Recipient)
		fmt.Printf("  Amount         : %s (%d Armoids)\n", amountText(txInfo.Tx.Amount), txInfo.Tx.Amount)
		fmt.Printf("  Miner Fee      : %s (%d Armoids)\n", amountText(txInfo.Tx.Fee), txInfo.Tx.Fee)
		fmt.Printf("  Nonce          : #%d\n", txInfo.Tx.Nonce)
		fmt.Printf("  Size           : %d bytes\n", txInfo.Tx.Size())
		fmt.Println("==================================================")
		return
	}

	// 2. Query Confirmations Mode
	if *confirmationsPtr != "" {
		txid := strings.TrimSpace(*confirmationsPtr)
		resp, err := httpGetAuth(fmt.Sprintf("%s/tx?hash=%s", daemonURL, url.QueryEscape(txid)))
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Failed to query transaction: %v", err))
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if resp.StatusCode != http.StatusOK {
			exitError(*jsonPtr, fmt.Sprintf("Transaction '%s' not found in mempool or chain", txid))
		}
		var txInfo struct {
			Status        string `json:"status"`
			Confirmations int    `json:"confirmations"`
		}
		_ = json.Unmarshal(data, &txInfo)
		if *jsonPtr {
			out, _ := json.Marshal(map[string]interface{}{
				"txid":          txid,
				"status":        txInfo.Status,
				"confirmations": txInfo.Confirmations,
			})
			fmt.Println(string(out))
			return
		}
		fmt.Printf("Transaction %s: %d confirmations (status: %s)\n", txid, txInfo.Confirmations, txInfo.Status)
		return
	}

	// 3. Estimate Fee Mode
	if *estimateFeePtr {
		nextHeight := queryNextBlockHeight(httpGetAuth, daemonURL, activeNet.NetworkID)
		typicalTxSize := wallet.TypicalTxEffectiveSize(nextHeight)
		estFee := wallet.EstimateMinMempoolFeeAtHeight(nil, "", 0, 0, nextHeight)
		const binaryTxSize = 5320
		binFee := core.CalculateMinMempoolFee(binaryTxSize)
		if *jsonPtr {
			out, _ := json.Marshal(map[string]interface{}{
				"typical_size_bytes": typicalTxSize,
				"fee_armx":           core.FormatArmxDecimal(estFee),
				"fee_armoids":        estFee,
				"binary_size_bytes":  binaryTxSize,
				"binary_fee_armx":    core.FormatArmxDecimal(binFee),
				"binary_fee_armoids": binFee,
			})
			fmt.Println(string(out))
			return
		}
		fmt.Println("==================================================")
		fmt.Println(" TRANSACTION FEE ESTIMATE:")
		fmt.Println("==================================================")
		fmt.Printf("  Estimated Payload Size : ~%d bytes (Post-Quantum ML-DSA-65)\n", typicalTxSize)
		fmt.Printf("  Estimated Minimum Fee  : %s (%d Armoids)\n", amountText(estFee), estFee)
		fmt.Printf("  TxBinaryV1 Compact Fee : %s (%d Armoids for ~%d bytes)\n", amountText(binFee), binFee, binaryTxSize)
		fmt.Println("==================================================")
		return
	}

	// 4. Mempool Inspection Mode
	if *mempoolPtr || *getMempoolInfoPtr {
		resp, err := httpGetAuth(daemonURL + "/mempool")
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Failed to query mempool from daemon (%s): %v", daemonURL, err))
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if resp.StatusCode != http.StatusOK {
			exitError(*jsonPtr, fmt.Sprintf("Failed to retrieve mempool from daemon (HTTP %d)", resp.StatusCode))
		}
		if *jsonPtr {
			fmt.Println(string(body))
			return
		}
		var txs []core.Transaction
		if json.Unmarshal(body, &txs) != nil {
			var mp struct {
				Transactions []core.Transaction `json:"transactions"`
			}
			if json.Unmarshal(body, &mp) == nil {
				txs = mp.Transactions
			}
		}
		totalBytes := 0
		for _, tx := range txs {
			totalBytes += tx.Size()
		}
		fmt.Println("==================================================")
		fmt.Println(" ARMAX MEMPOOL QUEUE (SENDER INSPECTION):")
		fmt.Println("==================================================")
		fmt.Printf("  Mempool Size    : %d unconfirmed transactions\n", len(txs))
		fmt.Printf("  Total Size      : %d bytes (%.2f KB)\n", totalBytes, float64(totalBytes)/1024.0)
		fmt.Println("--------------------------------------------------")
		for i, tx := range txs {
			fmt.Printf("  [%d] TXID: %s\n", i+1, tx.HashHex())
			fmt.Printf("      From : %s\n", tx.Sender)
			fmt.Printf("      To   : %s\n", tx.Recipient)
			fmt.Printf("      Amt  : %s | Fee: %s | Nonce #%d | Size: %d bytes\n",
				core.FormatArmxDecimal(tx.Amount), core.FormatArmxDecimal(tx.Fee), tx.Nonce, tx.Size())
		}
		if len(txs) == 0 {
			fmt.Println("  (no unconfirmed transactions in mempool)")
		}
		fmt.Println("==================================================")
		return
	}

	if !*jsonPtr {
		fmt.Println("==================================================")
		fmt.Println(" ARMAXCOIN (" + core.ActiveTicker() + ") - POST-QUANTUM TRANSACTION SENDER")
		fmt.Println("==================================================")
		fmt.Printf("[+] Target Network   : %s (%s, RPC: %s)\n", strings.ToUpper(activeNet.Name), activeNet.NetworkID, activeNet.RPCPort)
	}

	// Resolve send amount (priority: -amount-armoids, then -amount, then -amount-armx)
	var finalAmount int64 = 0
	if amountArmoidsSet {
		if *amountArmoidsPtr <= 0 {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount-armoids '%d': must be greater than 0", *amountArmoidsPtr))
		}
		if *amountArmoidsPtr > core.MaxSupply {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount-armoids '%d': exceeds maximum supply (%d)", *amountArmoidsPtr, core.MaxSupply))
		}
		finalAmount = *amountArmoidsPtr
	} else if *amountPtr != "" {
		parsed, err := core.ParseArmxDecimal(*amountPtr)
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount '%s': %v", *amountPtr, err))
		}
		if parsed <= 0 {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount '%s': must be greater than 0", *amountPtr))
		}
		finalAmount = parsed
	} else if *amountArmxPtr != "" {
		parsed, err := core.ParseArmxDecimal(*amountArmxPtr)
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount-armx '%s': %v", *amountArmxPtr, err))
		}
		if parsed <= 0 {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount-armx '%s': must be greater than 0", *amountArmxPtr))
		}
		finalAmount = parsed
	}

	// Resolve transaction fee (explicit -fee / -fee-armoids must never be negative or silently upgraded)
	var userFee int64 = 0
	userFeeExplicit := false
	if feeArmoidsSet {
		if *feeArmoidsPtr < 0 {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -fee-armoids '%d': cannot be negative", *feeArmoidsPtr))
		}
		if *feeArmoidsPtr > core.MaxSupply {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -fee-armoids '%d': exceeds maximum supply (%d)", *feeArmoidsPtr, core.MaxSupply))
		}
		userFee = *feeArmoidsPtr
		userFeeExplicit = true
	} else if feeSet {
		parsedFee, err := core.ParseArmxDecimal(*feePtr)
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -fee '%s': %v", *feePtr, err))
		}
		if parsedFee < 0 {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -fee '%s': cannot be negative", *feePtr))
		}
		userFee = parsedFee
		userFeeExplicit = true
	}

	if *toPtr == "" || finalAmount <= 0 {
		printUsage()
		os.Exit(2)
	}
	if *waitPtr && *waitTimeoutPtr <= 0 {
		exitError(*jsonPtr, fmt.Sprintf("Invalid -wait-timeout '%s': must be greater than 0", *waitTimeoutPtr))
	}

	minBoundFee := userFee
	if minPossible := core.CalculateMinMempoolFee(5320); minBoundFee < minPossible {
		minBoundFee = minPossible
	}
	if finalAmount > core.MaxSupply-minBoundFee {
		exitError(*jsonPtr, fmt.Sprintf("Transaction amount (%d) + fee (%d) exceeds maximum supply (%d)", finalAmount, minBoundFee, core.MaxSupply))
	}

	if !core.ValidateAddress(*toPtr) {
		// Fail in the wallet, before any key is unlocked or anything is signed.
		if netID, ok := core.NetworkIDForAddress(*toPtr); ok {
			exitError(*jsonPtr, fmt.Sprintf("Rejected before signing: recipient '%s' is a %s address, but armsend targets %s (expected %s1...)",
				*toPtr, netID, activeNet.NetworkID, core.ActiveAddressHRP()))
		}
		exitError(*jsonPtr, fmt.Sprintf("Invalid recipient address '%s': must be canonical Bech32 for this network (%s1...)", *toPtr, core.ActiveAddressHRP()))
	}

	// Inspect unencrypted keystore metadata before prompting for a passphrase so self-transfers
	// and -dry-run never prompt for or decrypt private key material unnecessarily.
	ksMeta, metaErr := readKeystorePublicMetadata(targetWalletFile)
	if metaErr != nil {
		exitError(*jsonPtr, fmt.Sprintf("Failed to read wallet keystore '%s': %v", targetWalletFile, metaErr))
	}
	if core.MatchAddress(ksMeta.Address, *toPtr) {
		exitError(*jsonPtr, fmt.Sprintf("Refusing self-transfer: recipient '%s' is the same as sender address '%s'", *toPtr, ksMeta.Address))
	}

	var senderAddr, senderPub string
	var unlockedWallet *wallet.Wallet
	if *dryRunPtr {
		if !core.ValidateAddress(ksMeta.Address) {
			if netID, ok := core.NetworkIDForAddress(ksMeta.Address); ok {
				exitError(*jsonPtr, fmt.Sprintf("Keystore belongs to network %s; active network is %s", netID, activeNet.NetworkID))
			}
			exitError(*jsonPtr, fmt.Sprintf("Keystore address '%s' is not valid for %s", ksMeta.Address, activeNet.NetworkID))
		}
		if derived, err := wallet.AddressFromPubKeyHex(strings.TrimSpace(ksMeta.PublicKey)); err != nil || !core.MatchAddress(ksMeta.Address, derived) {
			exitError(*jsonPtr, "Keystore integrity failure: stored public key does not match stored address")
		}
		senderAddr = ksMeta.Address
		senderPub = strings.TrimSpace(ksMeta.PublicKey)
	} else {
		passphrase, err := wallet.PromptPassphrase("ARMX_WALLET_PASSPHRASE", "Enter keystore passphrase: ")
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Passphrase error: %v", err))
		}
		w, err := wallet.DecryptAndLoadKeystore(passphrase, targetWalletFile)
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Failed to unlock wallet keystore '%s': %v", targetWalletFile, err))
		}
		defer w.Zeroize()
		if core.MatchAddress(w.Address, *toPtr) {
			exitError(*jsonPtr, fmt.Sprintf("Refusing self-transfer: recipient '%s' is the same as sender address '%s'", *toPtr, w.Address))
		}
		unlockedWallet = w
		senderAddr = w.Address
		senderPub = w.PublicKey
	}

	if !*jsonPtr {
		fmt.Printf("[~] Querying account nonce and balance from %s...\n", rpcauth.SanitizeURL(daemonURL))
	}
	resp, err := httpGetAuth(fmt.Sprintf("%s/balance?address=%s", daemonURL, url.QueryEscape(senderAddr)))
	if err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Failed to query daemon: %v", err))
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		exitError(*jsonPtr, fmt.Sprintf("Failed to query balance from daemon (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body))))
	}
	// Fail closed: every armcoind (including v1.0.12) sets X-Network-ID on all responses, so a
	// missing header means the endpoint cannot prove which network it serves.
	netHeader := strings.TrimSpace(resp.Header.Get("X-Network-ID"))
	if netHeader == "" {
		exitError(*jsonPtr, fmt.Sprintf("Network check failed: daemon did not report X-Network-ID; refusing to sign for %s", activeNet.NetworkID))
	}
	if !strings.EqualFold(netHeader, activeNet.NetworkID) {
		exitError(*jsonPtr, fmt.Sprintf("Network mismatch: daemon is on %s, expected %s", netHeader, activeNet.NetworkID))
	}

	var balResp BalanceResponse
	if err := json.Unmarshal(body, &balResp); err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Invalid response from daemon: %s", string(body)))
	}

	txNonce := balResp.NextNonce
	if txNonce <= 0 {
		txNonce = balResp.PendingNonce + 1
	}

	nextHeight := queryNextBlockHeight(httpGetAuth, daemonURL, activeNet.NetworkID)
	pubWallet := &wallet.Wallet{Address: senderAddr, PublicKey: senderPub}

	// Determine exact relay fee without calling PrivateKey.Sign.
	var txFee int64
	var effSize int
	if userFeeExplicit {
		candidate := core.Transaction{
			Sender:    senderAddr,
			SenderPub: senderPub,
			Recipient: *toPtr,
			Amount:    finalAmount,
			Fee:       userFee,
			Nonce:     txNonce,
		}
		effSize = measureStandardTxEffectiveSize(candidate, nextHeight)
		minRequiredFee := core.CalculateMinMempoolFee(effSize)
		if userFee < minRequiredFee {
			exitError(*jsonPtr, fmt.Sprintf("Specified fee %s (%d Armoids) is below required minimum relay fee %s (%d Armoids for %d effective bytes); omit -fee/-fee-armoids for automatic fee or raise the fee",
				amountText(userFee), userFee, amountText(minRequiredFee), minRequiredFee, effSize))
		}
		txFee = userFee
	} else {
		txFee = wallet.EstimateMinMempoolFeeAtHeight(pubWallet, *toPtr, finalAmount, txNonce, nextHeight)
		candidate := core.Transaction{
			Sender:    senderAddr,
			SenderPub: senderPub,
			Recipient: *toPtr,
			Amount:    finalAmount,
			Fee:       txFee,
			Nonce:     txNonce,
		}
		effSize = measureStandardTxEffectiveSize(candidate, nextHeight)
		if !*jsonPtr {
			fmt.Printf("[+] Automatic fee applied: %s (%d Armoids for %d effective bytes)\n",
				amountText(txFee), txFee, effSize)
		}
	}

	if finalAmount > core.MaxSupply-txFee {
		exitError(*jsonPtr, fmt.Sprintf("Transaction amount (%d) + fee (%d) exceeds maximum supply (%d)", finalAmount, txFee, core.MaxSupply))
	}

	totalCost := finalAmount + txFee
	availBal := balResp.PendingBalance
	if balResp.ImmatureBalance > 0 || balResp.SpendableBalance > 0 {
		availBal = balResp.SpendableBalance
	}
	if availBal < totalCost {
		if balResp.ImmatureBalance > 0 {
			exitError(*jsonPtr, fmt.Sprintf("Insufficient spendable balance: has %s spendable (%s immature < %d blocks), requires %s (amount %s + fee %s)",
				amountText(availBal), amountText(balResp.ImmatureBalance), activeNet.CoinbaseMaturity,
				amountText(totalCost), core.FormatArmxDecimal(finalAmount), core.FormatArmxDecimal(txFee)))
		}
		exitError(*jsonPtr, fmt.Sprintf("Insufficient balance: has %s, requires %s (amount %s + fee %s)",
			amountText(availBal), amountText(totalCost), core.FormatArmxDecimal(finalAmount), core.FormatArmxDecimal(txFee)))
	}

	if !*jsonPtr {
		fmt.Printf("[+] Sender Address     : %s\n", senderAddr)
		fmt.Printf("[+] Available Balance  : %s (%d Armoids)\n", amountText(balResp.PendingBalance), balResp.PendingBalance)
		fmt.Printf("[+] Current Nonce      : #%d\n", balResp.PendingNonce)
		fmt.Printf("[+] Next TX Nonce      : #%d\n", txNonce)
	}

	tx := core.Transaction{
		Sender:    senderAddr,
		SenderPub: senderPub,
		Recipient: *toPtr,
		Amount:    finalAmount,
		Fee:       txFee,
		Nonce:     txNonce,
		SigAlg:    pqsig.SigAlgMLDSA65,
	}

	// Handle Dry-Run Mode without producing a live signature.
	if *dryRunPtr {
		preview := tx
		preview.Signature = placeholderSigHex
		preview.InvalidateCache()
		previewSize := preview.Size()
		if *jsonPtr {
			out, _ := json.Marshal(map[string]interface{}{
				"status":         "valid",
				"dry_run":        true,
				"txid":           preview.HashHex(),
				"sender":         preview.Sender,
				"recipient":      preview.Recipient,
				"amount":         core.FormatArmxDecimal(preview.Amount),
				"amount_armoids": preview.Amount,
				"fee":            core.FormatArmxDecimal(preview.Fee),
				"fee_armoids":    preview.Fee,
				"nonce":          preview.Nonce,
				"size":           previewSize,
			})
			fmt.Println(string(out))
			return
		}
		fmt.Println("==================================================")
		fmt.Println(" DRY-RUN TRANSACTION VALIDATION SUCCEEDED:")
		fmt.Println("==================================================")
		fmt.Printf("  Network        : %s\n", sendNetworkLabel(activeNet.NetworkID))
		fmt.Printf("  TXID / Hash    : %s\n", preview.HashHex())
		fmt.Printf("  Sender         : %s\n", preview.Sender)
		fmt.Printf("  Recipient      : %s\n", preview.Recipient)
		fmt.Printf("  Amount         : %s (%d Armoids)\n", core.FormatAmountWithTicker(preview.Amount, activeNet.NetworkID), preview.Amount)
		fmt.Printf("  Miner Fee      : %s (%d Armoids)\n", core.FormatAmountWithTicker(preview.Fee, activeNet.NetworkID), preview.Fee)
		fmt.Printf("  Nonce          : #%d\n", preview.Nonce)
		fmt.Printf("  Payload Size   : %d bytes (ML-DSA-65 quantum-safe)\n", previewSize)
		fmt.Println("  Broadcast      : SKIPPED (dry-run mode: no live signature generated or broadcast)")
		fmt.Println("==================================================")
		return
	}

	// Require explicit confirmation before signing and broadcasting unless -yes or -json is set.
	if !*yesPtr && !*jsonPtr {
		if err := confirmBroadcast(os.Stdin, os.Stdout, activeNet, tx.Sender, tx.Recipient, tx.Amount, tx.Fee, tx.Nonce); err != nil {
			exitError(*jsonPtr, err.Error())
		}
	}

	// Sign exactly once right before broadcast.
	if err := tx.Sign(unlockedWallet.PrivateKey); err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Post-quantum signature creation failed: %v", err))
	}
	if postMinFee := core.CalculateMinMempoolFee(core.FeeEffectiveTxSize(&tx, nextHeight)); tx.Fee < postMinFee {
		exitError(*jsonPtr, fmt.Sprintf("Signed transaction fee %d Armoids is below required relay fee %d Armoids; aborting broadcast", tx.Fee, postMinFee))
	}

	txData, _ := json.Marshal(tx)
	if !*jsonPtr {
		fmt.Printf("[~] Sending %s (fee %s) to %s on %s\n",
			core.FormatAmountWithTicker(tx.Amount, activeNet.NetworkID), core.FormatAmountWithTicker(tx.Fee, activeNet.NetworkID),
			tx.Recipient, sendNetworkLabel(activeNet.NetworkID))
		fmt.Printf("[~] Broadcasting transaction to mempool: %s/tx/new...\n", rpcauth.SanitizeURL(daemonURL))
	}

	postResp, err := httpPostAuth(daemonURL+"/tx/new", "application/json", bytes.NewBuffer(txData))
	if err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Broadcast failed: %v", err))
	}
	defer postResp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(postResp.Body, 1<<20))
	if postResp.StatusCode != http.StatusOK {
		if *jsonPtr {
			out, _ := json.Marshal(map[string]interface{}{
				"status":  "error",
				"code":    postResp.StatusCode,
				"message": string(respBytes),
			})
			fmt.Println(string(out))
		} else {
			fmt.Println("==================================================")
			fmt.Fprintf(os.Stderr, "[-] Transaction rejected by node (HTTP %d):\n", postResp.StatusCode)
			fmt.Printf("    %s\n", string(respBytes))
			fmt.Println("==================================================")
		}
		os.Exit(1)
	}

	txHash := tx.HashHex()

	if *jsonPtr {
		out, _ := json.Marshal(map[string]interface{}{
			"status":         "broadcast_success",
			"txid":           txHash,
			"sender":         tx.Sender,
			"recipient":      tx.Recipient,
			"amount":         core.FormatArmxDecimal(tx.Amount),
			"amount_armoids": tx.Amount,
			"fee":            core.FormatArmxDecimal(tx.Fee),
			"fee_armoids":    tx.Fee,
			"nonce":          tx.Nonce,
			"size":           tx.Size(),
		})
		fmt.Println(string(out))
	} else {
		fmt.Println("==================================================")
		fmt.Println(" POST-QUANTUM TRANSACTION BROADCAST SUCCESSFUL!")
		fmt.Printf("   Network     : %s\n", sendNetworkLabel(activeNet.NetworkID))
		fmt.Printf("   TXID / Hash : %s\n", txHash)
		fmt.Printf("   Sender      : %s\n", tx.Sender)
		fmt.Printf("   Recipient   : %s\n", tx.Recipient)
		fmt.Printf("   Amount      : %s (%d Armoids)\n", core.FormatAmountWithTicker(tx.Amount, activeNet.NetworkID), tx.Amount)
		fmt.Printf("   Miner Fee   : %s (%d Armoids)\n", core.FormatAmountWithTicker(tx.Fee, activeNet.NetworkID), tx.Fee)
		fmt.Printf("   Nonce       : #%d\n", tx.Nonce)
		fmt.Printf("   Size        : %d bytes (ML-DSA-65 NIST FIPS 204)\n", tx.Size())
		fmt.Printf("   Timestamp   : %s\n", time.Now().Format("2006-01-02 15:04:05"))
		fmt.Println("   Status      : Broadcast to P2P mempool. Awaiting block inclusion.")
		fmt.Println("==================================================")
	}

	// Handle Wait Confirmation Mode with timeout, X-Network-ID check, and eviction detection.
	if *waitPtr {
		if err := waitForConfirmation(txHash, daemonURL, activeNet.NetworkID, *waitTimeoutPtr, defaultWaitInterval, *jsonPtr, httpGetAuth); err != nil {
			exitError(*jsonPtr, err.Error())
		}
	}
}
