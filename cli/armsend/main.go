package main

import (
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
	"github.com/armaxcoincore/armax-coin/wallet"
)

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

func printUsage() {
	fmt.Fprint(os.Stderr, `armsend - send coins and query transactions

Usage:
  armsend -to <ADDRESS> -amount <DECIMAL> [-fee <DECIMAL>] [-wallet <FILE>]
  armsend -to <ADDRESS> -amount-armoids <N> [-fee-armoids <N>] [-wallet <FILE>]
  armsend -mempool | -decode <TXID> | -confirmations <TXID> | -estimatefee | -info | -version

Sending:    -to, -amount, -amount-armoids, -fee, -fee-armoids, -dry-run, -wait
Connection: -network, -daemon, -rpcport, -p2pport, -rpcuser, -rpcpassword, -datadir
Output:     -json (machine-readable; errors are JSON objects on stdout)

Environment:
  ARMX_NETWORK            network profile (testnet, mainnet)
  ARMX_WALLET_PASSPHRASE  keystore passphrase (skips the prompt)
  ARMX_DATA_DIR           data directory

Examples:
  armsend -to armx1... -amount 10.5
  armsend -to armx1... -amount 10.5 -fee 0.0001 -dry-run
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
	dryRunPtr := flag.Bool("dry-run", false, "Validate transaction parameters and balance without broadcasting to network")
	estimateFeePtr := flag.Bool("estimatefee", false, "Calculate and display estimated minimum transaction fee")
	mempoolPtr := flag.Bool("mempool", false, "Display unconfirmed transactions waiting in daemon mempool")
	getMempoolInfoPtr := flag.Bool("getmempoolinfo", false, "Display unconfirmed transactions waiting in daemon mempool (deprecated alias for -mempool)")
	decodePtr := flag.String("decode", "", "Query and decode details of a transaction by TXID")
	confirmationsPtr := flag.String("confirmations", "", "Query confirmation count for a given transaction TXID")
	waitPtr := flag.Bool("wait", false, "Wait until transaction is included in a block with at least 1 confirmation")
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
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "wallet" || f.Name == "file" {
			walletExplicit = true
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

	// Helper function for authenticated HTTP GET requests
	httpGetAuth := func(endpoint string) (*http.Response, error) {
		client := &http.Client{Timeout: 10 * time.Second}
		req, err := http.NewRequest("GET", endpoint, nil)
		if err != nil {
			return nil, err
		}
		if *rpcUserPtr != "" || *rpcPasswordPtr != "" {
			req.SetBasicAuth(*rpcUserPtr, *rpcPasswordPtr)
		}
		return client.Do(req)
	}

	// Helper function for authenticated HTTP POST requests
	httpPostAuth := func(endpoint string, contentType string, body io.Reader) (*http.Response, error) {
		client := &http.Client{Timeout: 15 * time.Second}
		req, err := http.NewRequest("POST", endpoint, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", contentType)
		if *rpcUserPtr != "" || *rpcPasswordPtr != "" {
			req.SetBasicAuth(*rpcUserPtr, *rpcPasswordPtr)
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
		fmt.Printf("  Amount         : %.8f %s (%d Armoids)\n", float64(txInfo.Tx.Amount)/1e8, core.ActiveTicker(), txInfo.Tx.Amount)
		fmt.Printf("  Miner Fee      : %.8f %s (%d Armoids)\n", float64(txInfo.Tx.Fee)/1e8, core.ActiveTicker(), txInfo.Tx.Fee)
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
				"fee_armx":           float64(estFee) / 1e8,
				"fee_armoids":        estFee,
				"binary_size_bytes":  binaryTxSize,
				"binary_fee_armoids": binFee,
			})
			fmt.Println(string(out))
			return
		}
		fmt.Println("==================================================")
		fmt.Println(" TRANSACTION FEE ESTIMATE:")
		fmt.Println("==================================================")
		fmt.Printf("  Estimated Payload Size : ~%d bytes (Post-Quantum ML-DSA-65)\n", typicalTxSize)
		fmt.Printf("  Estimated Minimum Fee  : %.8f %s (%d Armoids)\n", float64(estFee)/1e8, core.ActiveTicker(), estFee)
		fmt.Printf("  TxBinaryV1 Compact Fee : %.8f %s (%d Armoids for ~%d bytes)\n", float64(binFee)/1e8, core.ActiveTicker(), binFee, binaryTxSize)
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
	if *amountArmoidsPtr > 0 {
		if *amountArmoidsPtr > core.MaxSupply {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount-armoids '%d': exceeds maximum supply (%d)", *amountArmoidsPtr, core.MaxSupply))
		}
		finalAmount = *amountArmoidsPtr
	} else if *amountPtr != "" {
		parsed, err := core.ParseArmxDecimal(*amountPtr)
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount '%s': %v", *amountPtr, err))
		}
		finalAmount = parsed
	} else if *amountArmxPtr != "" {
		parsed, err := core.ParseArmxDecimal(*amountArmxPtr)
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -amount-armx '%s': %v", *amountArmxPtr, err))
		}
		finalAmount = parsed
	}

	// Resolve transaction fee
	var userFee int64 = 0
	if *feeArmoidsPtr > 0 {
		if *feeArmoidsPtr > core.MaxSupply {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -fee-armoids '%d': exceeds maximum supply (%d)", *feeArmoidsPtr, core.MaxSupply))
		}
		userFee = *feeArmoidsPtr
	} else if *feePtr != "" {
		parsedFee, err := core.ParseArmxDecimal(*feePtr)
		if err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Invalid -fee '%s': %v", *feePtr, err))
		}
		userFee = parsedFee
	}

	if *toPtr == "" || finalAmount <= 0 {
		printUsage()
		os.Exit(2)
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

	passphrase, err := wallet.PromptPassphrase("ARMX_WALLET_PASSPHRASE", "Enter keystore passphrase: ")
	if err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Passphrase error: %v", err))
	}

	w, err := wallet.DecryptAndLoadKeystore(passphrase, targetWalletFile)
	if err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Failed to unlock wallet keystore '%s': %v", targetWalletFile, err))
	}
	defer w.Zeroize()

	if !*jsonPtr {
		fmt.Printf("[~] Querying account nonce and balance from %s...\n", daemonURL)
	}
	resp, err := httpGetAuth(fmt.Sprintf("%s/balance?address=%s", daemonURL, url.QueryEscape(w.Address)))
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
	preSignMinFee := userFee
	if estFee := wallet.EstimateMinMempoolFeeAtHeight(w, *toPtr, finalAmount, txNonce, nextHeight); preSignMinFee < estFee {
		preSignMinFee = estFee
	}
	if finalAmount > core.MaxSupply-preSignMinFee {
		exitError(*jsonPtr, fmt.Sprintf("Transaction amount (%d) + fee (%d) exceeds maximum supply (%d)", finalAmount, preSignMinFee, core.MaxSupply))
	}

	preSignAvailBal := balResp.PendingBalance
	if balResp.ImmatureBalance > 0 || balResp.SpendableBalance > 0 {
		preSignAvailBal = balResp.SpendableBalance
	}
	if preSignAvailBal < finalAmount+preSignMinFee {
		preSignTotal := finalAmount + preSignMinFee
		if balResp.ImmatureBalance > 0 {
			exitError(*jsonPtr, fmt.Sprintf("Insufficient spendable balance: has %.8f %s spendable (%.8f %s immature < %d blocks), requires %.8f %s (amount %.8f + fee %.8f)",
				float64(preSignAvailBal)/1e8, core.ActiveTicker(), float64(balResp.ImmatureBalance)/1e8, core.ActiveTicker(), activeNet.CoinbaseMaturity,
				float64(preSignTotal)/1e8, core.ActiveTicker(), float64(finalAmount)/1e8, float64(preSignMinFee)/1e8))
		}
		exitError(*jsonPtr, fmt.Sprintf("Insufficient balance: has %.8f %s, requires %.8f %s (amount %.8f + fee %.8f)",
			float64(preSignAvailBal)/1e8, core.ActiveTicker(), float64(preSignTotal)/1e8, core.ActiveTicker(), float64(finalAmount)/1e8, float64(preSignMinFee)/1e8))
	}

	if !*jsonPtr {
		fmt.Printf("[+] Sender Address     : %s\n", w.Address)
		fmt.Printf("[+] Available Balance  : %.8f %s (%d Armoids)\n", float64(balResp.PendingBalance)/1e8, core.ActiveTicker(), balResp.PendingBalance)
		fmt.Printf("[+] Current Nonce      : #%d\n", balResp.PendingNonce)
	}

	if !*jsonPtr {
		fmt.Printf("[+] Next TX Nonce      : #%d\n", txNonce)
	}

	// Construct transaction and calculate minimum fee using consensus FeeEffectiveTxSize
	tx := core.Transaction{
		Sender:    w.Address,
		SenderPub: w.PublicKey,
		Recipient: *toPtr,
		Amount:    finalAmount,
		Fee:       userFee,
		Nonce:     txNonce,
	}

	if err := tx.Sign(w.PrivateKey); err != nil {
		exitError(*jsonPtr, fmt.Sprintf("Post-quantum signature creation failed: %v", err))
	}

	effSize := core.FeeEffectiveTxSize(&tx, nextHeight)
	minRequiredFee := core.CalculateMinMempoolFee(effSize)
	if userFee < minRequiredFee {
		if userFee == 0 {
			if !*jsonPtr {
				fmt.Printf("[+] Automatic fee applied: %.8f %s (%d Armoids for %d effective bytes)\n",
					float64(minRequiredFee)/1e8, core.ActiveTicker(), minRequiredFee, effSize)
			}
		} else {
			if !*jsonPtr {
				fmt.Fprintf(os.Stderr, "[!] User fee (%.8f %s) below minimum relay fee. Automatically upgraded to: %.8f %s (%d Armoids for %d effective bytes)\n",
					float64(userFee)/1e8, core.ActiveTicker(), float64(minRequiredFee)/1e8, core.ActiveTicker(), minRequiredFee, effSize)
			}
		}
		tx.Fee = minRequiredFee
		if err := tx.Sign(w.PrivateKey); err != nil {
			exitError(*jsonPtr, fmt.Sprintf("Re-signing failed: %v", err))
		}
		if effAfter := core.FeeEffectiveTxSize(&tx, nextHeight); core.CalculateMinMempoolFee(effAfter) > tx.Fee {
			tx.Fee = core.CalculateMinMempoolFee(effAfter)
			if err := tx.Sign(w.PrivateKey); err != nil {
				exitError(*jsonPtr, fmt.Sprintf("Re-signing failed: %v", err))
			}
		}
	}

	if finalAmount > core.MaxSupply-tx.Fee {
		exitError(*jsonPtr, fmt.Sprintf("Transaction amount (%d) + fee (%d) exceeds maximum supply (%d)", finalAmount, tx.Fee, core.MaxSupply))
	}
	totalCost := finalAmount + tx.Fee
	availBal := balResp.PendingBalance
	if balResp.ImmatureBalance > 0 || balResp.SpendableBalance > 0 {
		availBal = balResp.SpendableBalance
	}
	if availBal < totalCost {
		if balResp.ImmatureBalance > 0 {
			exitError(*jsonPtr, fmt.Sprintf("Insufficient spendable balance: has %.8f %s spendable (%.8f %s immature < %d blocks), requires %.8f %s (amount %.8f + fee %.8f)",
				float64(availBal)/1e8, core.ActiveTicker(), float64(balResp.ImmatureBalance)/1e8, core.ActiveTicker(), activeNet.CoinbaseMaturity,
				float64(totalCost)/1e8, core.ActiveTicker(), float64(finalAmount)/1e8, float64(tx.Fee)/1e8))
		}
		exitError(*jsonPtr, fmt.Sprintf("Insufficient balance: has %.8f %s, requires %.8f %s (amount %.8f + fee %.8f)",
			float64(availBal)/1e8, core.ActiveTicker(), float64(totalCost)/1e8, core.ActiveTicker(), float64(finalAmount)/1e8, float64(tx.Fee)/1e8))
	}

	// Handle Dry-Run Mode
	if *dryRunPtr {
		if *jsonPtr {
			out, _ := json.Marshal(map[string]interface{}{
				"status":    "valid",
				"dry_run":   true,
				"txid":      tx.HashHex(),
				"sender":    tx.Sender,
				"recipient": tx.Recipient,
				"amount":    float64(tx.Amount) / 1e8,
				"fee":       float64(tx.Fee) / 1e8,
				"nonce":     tx.Nonce,
				"size":      tx.Size(),
			})
			fmt.Println(string(out))
			return
		}
		fmt.Println("==================================================")
		fmt.Println(" DRY-RUN TRANSACTION VALIDATION SUCCEEDED:")
		fmt.Println("==================================================")
		fmt.Printf("  Network        : %s\n", sendNetworkLabel(activeNet.NetworkID))
		fmt.Printf("  TXID / Hash    : %s\n", tx.HashHex())
		fmt.Printf("  Sender         : %s\n", tx.Sender)
		fmt.Printf("  Recipient      : %s\n", tx.Recipient)
		fmt.Printf("  Amount         : %s (%d Armoids)\n", core.FormatAmountWithTicker(tx.Amount, activeNet.NetworkID), tx.Amount)
		fmt.Printf("  Miner Fee      : %s (%d Armoids)\n", core.FormatAmountWithTicker(tx.Fee, activeNet.NetworkID), tx.Fee)
		fmt.Printf("  Nonce          : #%d\n", tx.Nonce)
		fmt.Printf("  Payload Size   : %d bytes (ML-DSA-65 quantum-safe)\n", tx.Size())
		fmt.Println("  Broadcast      : SKIPPED (dry-run mode: no transaction broadcast)")
		fmt.Println("==================================================")
		return
	}

	txData, _ := json.Marshal(tx)
	if !*jsonPtr {
		fmt.Printf("[~] Sending %s (fee %s) to %s on %s\n",
			core.FormatAmountWithTicker(tx.Amount, activeNet.NetworkID), core.FormatAmountWithTicker(tx.Fee, activeNet.NetworkID),
			tx.Recipient, sendNetworkLabel(activeNet.NetworkID))
		fmt.Printf("[~] Broadcasting transaction to mempool: %s/tx/new...\n", daemonURL)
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
			"status":    "broadcast_success",
			"txid":      txHash,
			"sender":    tx.Sender,
			"recipient": tx.Recipient,
			"amount":    float64(tx.Amount) / 1e8,
			"fee":       float64(tx.Fee) / 1e8,
			"nonce":     tx.Nonce,
			"size":      tx.Size(),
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

	// Handle Wait Confirmation Mode
	if *waitPtr {
		waitStart := time.Now()
		if !*jsonPtr {
			fmt.Printf("[~] Waiting for transaction %s to be included in block...\n", txHash)
		}
		for {
			time.Sleep(3 * time.Second)
			checkResp, err := httpGetAuth(fmt.Sprintf("%s/tx?hash=%s", daemonURL, url.QueryEscape(txHash)))
			if err != nil {
				continue
			}
			data, _ := io.ReadAll(io.LimitReader(checkResp.Body, 4<<20))
			checkResp.Body.Close()
			if checkResp.StatusCode == http.StatusOK {
				var res struct {
					Status        string `json:"status"`
					BlockIndex    int    `json:"block_index"`
					Confirmations int    `json:"confirmations"`
				}
				if json.Unmarshal(data, &res) == nil && res.Status == "confirmed" && res.Confirmations >= 1 {
					if !*jsonPtr {
						elapsed := int(time.Since(waitStart).Seconds())
						fmt.Printf("[%s] [OK] Transaction mined into Block #%d (%d confirmation(s), %ds)!\n",
							time.Now().Format("15:04:05"), res.BlockIndex, res.Confirmations, elapsed)
					}
					break
				}
			}
		}
	}
}
