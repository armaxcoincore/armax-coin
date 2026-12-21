package main

import (
	"bufio"
	"bytes"
	"context"
	cryptoRand "crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/armaxcoincore/armax-coin/armaxhash"
	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/core/pqsig"
	"github.com/armaxcoincore/armax-coin/internal/powjob"
	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
	"github.com/armaxcoincore/armax-coin/wallet"
)

var (
	_ = wallet.ValidateAddress
)

type MineResponse struct {
	Status  string      `json:"status"`
	Message string      `json:"message"`
	Block   interface{} `json:"block"`
}

type BlockTemplate struct {
	Version           int                `json:"version"`
	PreviousBlockHash string             `json:"previousblockhash"`
	Height            int                `json:"height"`
	CurTime           int64              `json:"curtime"`
	MinTime           int64              `json:"mintime,omitempty"`
	MaxTime           int64              `json:"maxtime,omitempty"`
	Difficulty        float64            `json:"difficulty"`
	DifficultyRatio   float64            `json:"difficulty_ratio,omitempty"`
	DifficultyHashes  string             `json:"difficulty_hashes,omitempty"`
	DAAEngine         string             `json:"daa_engine,omitempty"`
	Target            string             `json:"target"`
	CoinbaseValue     int64              `json:"coinbasevalue"`
	Transactions      []core.Transaction `json:"transactions"`
	MerkleRoot        string             `json:"merkleroot"`
	PoWAlgo           string             `json:"pow_algo,omitempty"`
	// Treasury split (additive; absent from older daemons, which never activate it).
	TreasuryActive  bool   `json:"treasury_active,omitempty"`
	TreasuryAddress string `json:"treasury_address,omitempty"`
	TreasuryValue   int64  `json:"treasury_value,omitempty"`
}

type SubmitBlockResponse struct {
	Status  string `json:"status"`
	Height  int    `json:"height"`
	Hash    string `json:"hash"`
	Message string `json:"message"`
}

// ClockSkewWarnSeconds is the local-versus-node clock difference above which the miner warns and,
// if the local clock is ahead, stamps blocks with node-aligned time instead.
const ClockSkewWarnSeconds = 60

// clockOffsetFromTemplate returns the number of seconds to add to the local clock so that block
// timestamps match the node clock reported in the template (curtime). A local clock that is ahead
// of the node by more than ClockSkewWarnSeconds would produce forward-stamped headers, so it is
// corrected. A clock that is behind is left alone: the template curtime can be raised by the
// node's minimum-valid-timestamp rule, and the timestamp is already clamped to mintime.
func clockOffsetFromTemplate(localNow, nodeCurTime int64) (offset int64, warning string) {
	skew := localNow - nodeCurTime
	switch {
	case skew > ClockSkewWarnSeconds:
		return -skew, fmt.Sprintf("local clock is %ds ahead of the node; block timestamps are aligned to node time. Enable NTP (Windows: w32tm /resync, Linux: timedatectl set-ntp true)", skew)
	case skew < -ClockSkewWarnSeconds:
		return 0, fmt.Sprintf("local clock is %ds behind the node (or the chain tip is forward-stamped); check NTP", -skew)
	}
	return 0, ""
}

const (
	maxStratumLineBytes = 64 * 1024
	stratumReadTimeout  = 5 * time.Minute
)

func readBoundedStratumLine(reader *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > maxBytes {
			return "", fmt.Errorf("stratum line exceeds maximum %d bytes", maxBytes)
		}
		if err == nil {
			return string(buf), nil
		}
		if err != bufio.ErrBufferFull {
			return "", err
		}
	}
}

func validateMinedBlockTemplate(tmpl *BlockTemplate) (*big.Int, error) {
	if tmpl == nil {
		return nil, errors.New("block template is nil")
	}
	if tmpl.Height < 0 {
		return nil, fmt.Errorf("invalid negative block template height %d", tmpl.Height)
	}
	if strings.TrimSpace(tmpl.PreviousBlockHash) == "" {
		return nil, errors.New("block template missing previousblockhash")
	}
	if tmpl.CoinbaseValue < 0 {
		return nil, fmt.Errorf("invalid negative coinbase value %d", tmpl.CoinbaseValue)
	}
	if tmpl.TreasuryActive && (tmpl.TreasuryValue <= 0 || !core.ValidateAddress(tmpl.TreasuryAddress)) {
		return nil, fmt.Errorf("block template has treasury_active but an invalid treasury address or value")
	}
	trimmedTarget := strings.TrimSpace(tmpl.Target)
	var targetInt *big.Int
	if trimmedTarget != "" {
		var ok bool
		targetInt, ok = new(big.Int).SetString(trimmedTarget, 16)
		if !ok {
			return nil, fmt.Errorf("invalid hex target in block template: %q", tmpl.Target)
		}
	} else if tmpl.Difficulty >= 1 && !math.IsNaN(tmpl.Difficulty) && !math.IsInf(tmpl.Difficulty, 0) {
		targetInt = core.DifficultyToTarget(int(tmpl.Difficulty))
	} else {
		return nil, errors.New("block template missing valid target")
	}
	if targetInt == nil || targetInt.Sign() <= 0 || targetInt.Cmp(core.MaxTarget256) > 0 {
		return nil, errors.New("block template target out of valid 256-bit range")
	}
	return targetInt, nil
}

// futureLimitSafetyMargin keeps a miner-side buffer under the consensus future-timestamp limit so
// clock drift between template and submission does not get a solved block rejected.
const futureLimitSafetyMargin = 30

// inheritedTipSafetyMargin reduces the wait buffer to 5s when candidateBlock.Timestamp merely
// inherits parent/template MinTime due to consensus Rule C2 rather than a locally advanced clock.
const inheritedTipSafetyMargin = 5

// futureLimitWaitWithMinTime returns how many seconds to pause before mining a block whose
// timestamp is too far ahead of nodeNow for the limit that applies at the given height.
// When blockTs <= minTs (clock is inheriting prev.Timestamp / tmpl.MinTime), the adaptive margin
// caps pausing to at most 5s to avoid starvation from sliding +600s third-party tips.
func futureLimitWaitWithMinTime(height int, blockTs, minTs, nodeNow int64) int64 {
	margin := int64(futureLimitSafetyMargin)
	if minTs > 0 && blockTs <= minTs {
		margin = inheritedTipSafetyMargin
	}
	allowed := core.MaxFutureTimestampSeconds(height) - margin
	if allowed < 0 {
		allowed = 0
	}
	over := blockTs - nodeNow - allowed
	if over <= 0 {
		return 0
	}
	if over > margin {
		over = margin
	}
	return over
}

// futureLimitWait returns how many seconds to pause (at most 30) before mining a block whose
// timestamp is too far ahead of nodeNow for the limit that applies at the given height. Waiting is
// correct because the timestamp becomes valid once real time catches up; 0 means mine now.
func futureLimitWait(height int, blockTs, nodeNow int64) int64 {
	return futureLimitWaitWithMinTime(height, blockTs, 0, nodeNow)
}

func main() {
	networkPtr := flag.String("network", "testnet", "Network profile (testnet, mainnet) [L1-3, L4-1]")
	localMainnetPtr := flag.Bool("local-mainnet", false, "Enable strictly local, isolated Mainnet mode (loopback only, no public seeds) [L4-1]")
	benchPtr := flag.Bool("benchmark", false, "Run CPU PoW hashing benchmark (hash/s per thread and total) [L1-6]")
	minerAddrPtr := flag.String("miner", "", "Reward recipient wallet address (Bech32 armx1... or armx1...worker)")
	workerPtr := flag.String("worker", "", "Pool worker identifier (default: 'default' or suffix after '.' in -miner)")
	poolURLPtr := flag.String("pool", "", "Comma-separated pool TCP endpoints (e.g. "+stratumTCPPrefix()+"127.0.0.1:3333)")
	stratumURLPtr := flag.String("stratum", "", "Alias for -pool ("+stratumTCPPrefix()+"host:port)")
	threadsPtr := flag.Int("threads", 0, "Number of CPU worker threads for local mining (0 = all CPU cores)")
	remotePtr := flag.Bool("remote", false, "Delegate mining execution to daemon node via /mine instead of local CPU")
	daemonURLPtr := flag.String("daemon", "", "Comma-separated RPC Daemon URLs or pool endpoints for failover redundancy")
	portPtr := flag.String("port", "", "RPC Daemon port (deprecated: use -rpcport)")
	rpcPortPtr := flag.String("rpcport", "", "RPC Daemon port (overrides default)")
	p2pPortPtr := flag.String("p2p", "", "P2P port (deprecated: use -p2pport)")
	p2pPortNewPtr := flag.String("p2pport", "", "P2P port (overrides default)")
	dataDirPtr := flag.String("datadir", "", "Custom data directory")
	delayPtr := flag.Int("delay", 2000, "Delay between mining rounds in milliseconds")
	keyPtr := flag.String("key", "", "Mining secret key (X-Mine-Key header for remote node authorization)")
	userPtr := flag.String("user", "", "RPC Basic Auth Username (or Stratum worker address when -pool is used)")
	passPtr := flag.String("pass", "", "RPC Basic Auth Password (or Stratum worker password when -pool is used)")
	rpcUserPtr := flag.String("rpcuser", "", "RPC Basic Auth Username (alias for -user)")
	rpcPasswordPtr := flag.String("rpcpassword", "", "RPC Basic Auth Password (alias for -pass)")
	getMiningInfoPtr := flag.Bool("getmininginfo", false, "Display mining info, height, difficulty, hashrate from daemon and exit")
	getWorkInfoPtr := flag.Bool("getworkinfo", false, "Display mining work template info from daemon and exit")
	mempoolPtr := flag.Bool("mempool", false, "Display unconfirmed transactions waiting in daemon mempool")
	getMempoolInfoPtr := flag.Bool("getmempoolinfo", false, "Display unconfirmed transactions waiting in daemon mempool (alias for -mempool)")
	dryRunPtr := flag.Bool("dry-run", false, "Verify configuration, miner address, and block template without performing mining rounds")
	statsIntervalPtr := flag.Int("statsinterval", 10, "Mining statistics display interval in seconds (default: 10)")
	stopPtr := flag.Bool("stop", false, "Display instructions to safely stop active mining process")
	infoPtr := flag.Bool("info", false, "Display active network profile configuration and exit [L3-8]")
	versionPtr := flag.Bool("version", false, "Display software release version and exit [L4-4]")
	flag.Parse()

	if *versionPtr {
		fmt.Printf("armminer v%s\n", core.Version)
		return
	}

	if *benchPtr {
		runMinerBenchmark()
		return
	}

	effRPCPort := *rpcPortPtr
	effP2PPort := *p2pPortNewPtr

	var explicitKey, explicitUser, explicitPass, explicitRPCUser, explicitRPCPass bool
	// Check deprecated flags and CLI secret flags with explicit warnings [L4-8]
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "port":
			fmt.Println("[!] Warning: -port is deprecated, please use -rpcport instead")
			if effRPCPort == "" {
				effRPCPort = *portPtr
			}
		case "p2p":
			fmt.Println("[!] Warning: -p2p is deprecated, please use -p2pport instead")
			if effP2PPort == "" {
				effP2PPort = *p2pPortPtr
			}
		case "key":
			explicitKey = true
			if *keyPtr != "" {
				fmt.Fprintln(os.Stderr, "[!] Warning: passing -key via CLI flag exposes secrets in process lists; prefer ARMX_MINE_KEY env var.")
			}
		case "user":
			explicitUser = true
		case "pass":
			explicitPass = true
			if *passPtr != "" {
				fmt.Fprintln(os.Stderr, "[!] Warning: passing -pass via CLI flag exposes secrets in process lists; prefer ARMX_RPC_PASSWORD env var for RPC.")
			}
		case "rpcuser":
			explicitRPCUser = true
		case "rpcpassword":
			explicitRPCPass = true
			if *rpcPasswordPtr != "" {
				fmt.Fprintln(os.Stderr, "[!] Warning: passing -rpcpassword via CLI flag exposes secrets in process lists; prefer ARMX_RPC_PASSWORD env var.")
			}
		}
	})

	if *dataDirPtr != "" {
		_ = os.Setenv("ARMX_DATA_DIR", *dataDirPtr)
	}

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
				fmt.Println("[!] Note: regtest profile cannot be selected via environment variable. Please specify '-network regtest' explicitly.")
			} else {
				netChoice = envNet
			}
		}
	}
	if strings.EqualFold(netChoice, "regtest") && !isExplicit {
		fmt.Println("[-] Error: regtest profile cannot be selected without explicit flag '-network regtest'")
		os.Exit(1)
	}
	if *localMainnetPtr {
		core.EnableLocalMainnet()
		if !isExplicit || strings.EqualFold(netChoice, "mainnet") {
			netChoice = "mainnet"
		} else {
			fmt.Printf("[-] Error: -local-mainnet cannot be combined with network '%s' (mainnet required)\n", netChoice)
			os.Exit(1)
		}
	}

	cliNet, err := core.ResolveCLINetwork(netChoice)
	if err != nil {
		fmt.Printf("[-] Invalid network profile '%s': %v\n", netChoice, err)
		os.Exit(1)
	}
	if err := core.SetNetwork(netChoice); err != nil {
		fmt.Printf("[-] Failed to set network profile '%s': %v\n", netChoice, err)
		os.Exit(1)
	}
	activeNet := core.GetActiveNetwork()
	fmt.Println("==================================================")
	fmt.Println(core.NetworkWarningLine())
	fmt.Printf("ARMAXCOIN (%s) - CONSENSUS WORKER ENGINE\n", core.ActiveTicker())
	fmt.Println("==================================================")
	fmt.Printf("[+] Target Network   : %s (%s, RPC: %s)\n", strings.ToUpper(activeNet.Name), activeNet.NetworkID, activeNet.RPCPort)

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

	stratumRawURLs := strings.TrimSpace(*poolURLPtr)
	if stratumRawURLs == "" {
		stratumRawURLs = strings.TrimSpace(*stratumURLPtr)
	}
	if stratumRawURLs == "" && isStratumURLList(*daemonURLPtr) {
		stratumRawURLs = strings.TrimSpace(*daemonURLPtr)
	}
	parsedStratumPools := parseStratumPoolAddresses(stratumRawURLs)
	isStratumMode := len(parsedStratumPools) > 0

	daemonURLs := *daemonURLPtr
	if daemonURLs == "" || isStratumMode {
		if effRPCPort != "" {
			daemonURLs = "http://127.0.0.1:" + effRPCPort
		} else {
			daemonURLs = cliNet.DaemonURL
		}
	}

	creds := resolveMinerCredentials(
		isStratumMode,
		*keyPtr, explicitKey,
		*userPtr, explicitUser,
		*passPtr, explicitPass,
		*rpcUserPtr, explicitRPCUser,
		*rpcPasswordPtr, explicitRPCPass,
		cookieCandidatesForNetwork(core.GetActiveNetwork().Name),
	)
	if creds.cookiePath != "" {
		fmt.Printf("[+] Loaded RPC authentication from %s\n", creds.cookiePath)
	}

	rawMinerInput := strings.TrimSpace(*minerAddrPtr)
	if rawMinerInput == "" && isStratumMode && creds.stratumUser != "" {
		rawMinerInput = strings.TrimSpace(creds.stratumUser)
	}
	minerAddress, parsedWorker := splitMinerWorker(rawMinerInput)
	workerName := strings.TrimSpace(*workerPtr)
	if workerName == "" {
		if parsedWorker != "" {
			workerName = parsedWorker
		} else {
			workerName = "default"
		}
	}

	// If miner address is not specified, attempt to read from isolated network wallet.json
	if minerAddress == "" {
		walletPath := wallet.GetDefaultWalletPathForNetwork(netChoice)
		if addr, err := loadMinerAddressFromKeystore(walletPath); err == nil {
			minerAddress = addr
			fmt.Printf("[+] Loaded miner address from %s: %s\n", walletPath, minerAddress)
		} else if !os.IsNotExist(err) {
			fmt.Printf("[!] Ignoring invalid miner keystore %s: %v\n", walletPath, err)
		}
	}

	// Parse comma-separated daemon list for high-availability failover
	rawDaemons := strings.Split(daemonURLs, ",")
	var parsedDaemons []string
	for _, d := range rawDaemons {
		trimmed := strings.TrimRight(strings.TrimSpace(d), "/")
		if trimmed != "" {
			if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
				trimmed = "http://" + trimmed
			}
			// Normalize localhost to 127.0.0.1 to avoid Windows IPv6 resolution latency/refusal
			trimmed = strings.Replace(trimmed, "http://localhost:", "http://127.0.0.1:", 1)
			trimmed = strings.Replace(trimmed, "https://localhost:", "https://127.0.0.1:", 1)
			parsedDaemons = append(parsedDaemons, trimmed)
		}
	}
	if len(parsedDaemons) == 0 {
		parsedDaemons = []string{"http://127.0.0.1:" + activeNet.RPCPort}
	}
	if err := guardLocalMainnetEndpoints(*localMainnetPtr, parsedDaemons, parsedStratumPools); err != nil {
		fmt.Printf("[-] %v\n", err)
		os.Exit(1)
	}
	if err := guardDaemonCredentials(parsedDaemons, &creds.cookieAutoLoaded, &creds.mineKey, &creds.rpcUser, &creds.rpcPass); err != nil {
		fmt.Printf("[-] %v\n", err)
		os.Exit(1)
	}

	numThreads, usingPhysicalDefault := GetOptimalCPUWorkerThreads(*threadsPtr)
	if numThreads < 1 {
		numThreads = 1
	}
	if usingPhysicalDefault {
		fmt.Printf("[+] CPU Threads      : %d physical core(s) auto-selected from %d logical cores (override with -threads N)\n", numThreads, runtime.NumCPU())
	}

	client := &http.Client{Timeout: 30 * time.Second}

	if *getMiningInfoPtr {
		activeDaemon := parsedDaemons[0]
		safeDaemon := rpcauth.SanitizeURL(activeDaemon)
		req, _ := http.NewRequest("GET", activeDaemon+"/getmininginfo", nil)
		if err := rpcauth.SetBasicAuth(req, creds.rpcUser, creds.rpcPass); err != nil {
			fmt.Printf("[-] %v\n", err)
			os.Exit(1)
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("[-] Failed to query mining info from %s: %v\n", safeDaemon, err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var info map[string]interface{}
		_ = json.Unmarshal(body, &info)
		fmt.Println("==================================================")
		fmt.Println("ARMAX MINING INFORMATION:")
		fmt.Println("==================================================")
		fmt.Printf("  Daemon Node       : %s\n", safeDaemon)
		fmt.Printf("  Network Profile   : %s\n", strings.ToUpper(activeNet.Name))
		fmt.Printf("  Block Height      : %v\n", info["blocks"])
		fmt.Printf("  Mining Difficulty : %s\n", rpcDifficultyDisplay(info))
		fmt.Printf("  Network Hashrate  : %v H/s\n", info["networkhashps"])
		fmt.Printf("  Mempool Size      : %v txs\n", info["pooledtx"])
		fmt.Printf("  Mining Enabled    : %v\n", info["generate"])
		fmt.Println("==================================================")
		return
	}

	if *getWorkInfoPtr {
		activeDaemon := parsedDaemons[0]
		safeDaemon := rpcauth.SanitizeURL(activeDaemon)
		tmpl, err := fetchBlockTemplate(client, activeDaemon, creds.mineKey, creds.rpcUser, creds.rpcPass)
		if err != nil {
			fmt.Printf("[-] Failed to query block template from %s: %v\n", safeDaemon, err)
			os.Exit(1)
		}
		fmt.Println("==================================================")
		fmt.Println("ARMAX MINING WORK TEMPLATE:")
		fmt.Println("==================================================")
		fmt.Printf("  Target Height     : #%d\n", tmpl.Height)
		fmt.Printf("  Previous Block    : %s\n", tmpl.PreviousBlockHash)
		fmt.Printf("  Difficulty        : %s\n", templateDifficulty(tmpl))
		fmt.Printf("  Target Hash Bound : %s\n", tmpl.Target)
		fmt.Printf("  Block Reward      : %.8f %s (%d Armoids)\n", float64(tmpl.CoinbaseValue)/1e8, core.ActiveTicker(), tmpl.CoinbaseValue)
		fmt.Printf("  Mempool Tx Count  : %d transaction(s)\n", len(tmpl.Transactions))
		fmt.Println("==================================================")
		return
	}

	if *dryRunPtr {
		fmt.Println("==================================================")
		fmt.Println("ARMAX MINER CONFIGURATION DRY-RUN:")
		fmt.Println("==================================================")
		fmt.Printf("  Network Profile   : %s (%s)\n", strings.ToUpper(activeNet.Name), activeNet.NetworkID)
		fmt.Printf("  Miner Address     : %s (Valid: %v)\n", minerAddress, core.ValidateAddress(minerAddress))
		fmt.Printf("  Worker Threads    : %d CPU threads\n", numThreads)
		if isStratumMode {
			fmt.Printf("  Active Pool       : %s%s (Worker: %s)\n", stratumTCPPrefix(), parsedStratumPools[0], workerName)
			if err := testStratumPoolConnection(parsedStratumPools[0], minerAddress, workerName, creds.stratumPass); err != nil {
				fmt.Printf("[-] Pool Auth Test  : FAILED (%v)\n", err)
				os.Exit(1)
			}
			fmt.Println("  Pool Auth Test    : SUCCESS (Subscribed & Authorized)")
		} else {
			fmt.Printf("  Active Daemon     : %s\n", rpcauth.SanitizeURL(parsedDaemons[0]))
			tmpl, err := fetchBlockTemplate(client, parsedDaemons[0], creds.mineKey, creds.rpcUser, creds.rpcPass)
			if err != nil {
				fmt.Printf("[-] Daemon Work Test : FAILED (%v)\n", err)
				os.Exit(1)
			}
			fmt.Printf("  Daemon Work Test  : SUCCESS (Target Block #%d, Difficulty: %s)\n", tmpl.Height, templateDifficulty(tmpl))
		}
		fmt.Println("  [OK] All mining parameters verified. Ready for mining.")
		fmt.Println("==================================================")
		return
	}

	if *stopPtr {
		fmt.Println("[*] Stopping armminer...")
		fmt.Println("[i] Active armminer instances can be safely stopped by sending SIGINT (Ctrl+C) or SIGTERM.")
		return
	}

	if *mempoolPtr || *getMempoolInfoPtr {
		activeDaemon := parsedDaemons[0]
		safeDaemon := rpcauth.SanitizeURL(activeDaemon)
		req, _ := http.NewRequest("GET", activeDaemon+"/mempool", nil)
		if err := rpcauth.SetBasicAuth(req, creds.rpcUser, creds.rpcPass); err != nil {
			fmt.Printf("[-] %v\n", err)
			os.Exit(1)
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("[-] Failed to query mempool from %s: %v\n", safeDaemon, err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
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
		fmt.Println("ARMAX MINER - MEMPOOL QUEUE INSPECTION:")
		fmt.Println("==================================================")
		fmt.Printf("  Daemon Node       : %s\n", safeDaemon)
		fmt.Printf("  Mempool Size      : %d transaction(s) pending\n", len(txs))
		fmt.Printf("  Total Memory Size : %d bytes (%.2f KB)\n", totalBytes, float64(totalBytes)/1024.0)
		fmt.Println("--------------------------------------------------")
		for i, tx := range txs {
			fmt.Printf("  [%d] TXID: %s\n", i+1, tx.HashHex())
			fmt.Printf("      From: %s -> To: %s\n", tx.Sender, tx.Recipient)
			fmt.Printf("      Amount: %s | Fee: %s | Nonce #%d | Size: %d bytes\n",
				core.FormatArmxDecimal(tx.Amount), core.FormatArmxDecimal(tx.Fee), tx.Nonce, tx.Size())
		}
		if len(txs) == 0 {
			fmt.Println("  (no unconfirmed transactions in mempool)")
		}
		fmt.Println("==================================================")
		return
	}

	// Verify miner address is present and valid before beginning actual mining loop
	if minerAddress == "" {
		expectedWallet := wallet.GetDefaultWalletPathForNetwork(netChoice)
		fmt.Printf("[!] Error: No miner address specified and %s could not be read.\n", expectedWallet)
		fmt.Printf("[!] Usage: armminer -network %s -miner <Bech32-armx1-address> or run armwallet -network %s -create first.\n", netChoice, netChoice)
		os.Exit(1)
	}
	if !core.ValidateAddress(minerAddress) {
		fmt.Printf("[!] Error: Miner address '%s' is not a valid Armaxcoin Bech32 address.\n", minerAddress)
		os.Exit(1)
	}

	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, os.Interrupt, syscall.SIGTERM)

	// Branch: Stratum v1 TCP Pool Mining Mode (stratum+tcp://)
	if isStratumMode {
		fmt.Printf("[+] Active Stratum Pools: %v (Failover count: %d)\n", parsedStratumPools, len(parsedStratumPools))
		fmt.Printf("[+] Reward Address      : %s (Worker: %s)\n", minerAddress, workerName)
		fmt.Printf("[+] Consensus Mode      : Stratum v1 Worker Session (%d worker threads)\n", numThreads)
		fmt.Println("[+] Connecting Stratum consensus session...")
		runStratumMiningLoop(stopChan, parsedStratumPools, minerAddress, workerName, creds.stratumPass, numThreads, *statsIntervalPtr)
		return
	}

	fmt.Printf("[+] Active RPC Daemons: %v (Failover count: %d)\n", sanitizeURLs(parsedDaemons), len(parsedDaemons))
	fmt.Printf("[+] Reward Address    : %s\n", minerAddress)
	if *remotePtr {
		fmt.Printf("[+] Mining Mode       : Remote Delegated (via daemon POST /mine)\n")
	} else {
		fmt.Printf("[+] Mining Mode       : Local CPU Engine (%d worker threads)\n", numThreads)
	}
	fmt.Println("[+] Starting mining loop...")

	currentDaemonIdx := 0
	var lastClockWarn time.Time

	// Branch: Delegated remote mining mode (POST /mine)
	if *remotePtr {
		runRemoteMiningLoop(stopChan, parsedDaemons, minerAddress, numThreads, creds.mineKey, creds.rpcUser, creds.rpcPass, *delayPtr)
		return
	}

	// Default: Standard local CPU mining engine (getblocktemplate + local hashing + submitblock)
	for {
		select {
		case <-stopChan:
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		default:
		}

		activeDaemon := parsedDaemons[currentDaemonIdx]
		safeDaemon := rpcauth.SanitizeURL(activeDaemon)

		// 1. Fetch block template from daemon
		tmpl, err := fetchBlockTemplate(client, activeDaemon, creds.mineKey, creds.rpcUser, creds.rpcPass)
		if err != nil {
			if errors.Is(err, errNodeSyncing) {
				fmt.Printf("[%s] [*] %v — waiting 3s for blockchain sync...\n", time.Now().Format("15:04:05"), err)
				select {
				case <-stopChan:
					fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
					return
				case <-time.After(3 * time.Second):
				}
				continue
			}
			fmt.Printf("[-] Failed to fetch block template from %s: %v\n", safeDaemon, err)
			waitDur := 3 * time.Second
			if len(parsedDaemons) > 1 {
				currentDaemonIdx = (currentDaemonIdx + 1) % len(parsedDaemons)
				fmt.Printf("[ Auto-Failover] Switching to next node: %s\n", rpcauth.SanitizeURL(parsedDaemons[currentDaemonIdx]))
				waitDur = 1 * time.Second
			}
			select {
			case <-stopChan:
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			case <-time.After(waitDur):
			}
			continue
		}

		// 2. Validate template & parse PoW target [MEDIUM-T4-05]
		targetInt, tmplErr := validateMinedBlockTemplate(tmpl)
		if tmplErr != nil {
			fmt.Printf("[-] Rejecting malformed block template from %s: %v\n", safeDaemon, tmplErr)
			waitDur := 3 * time.Second
			if len(parsedDaemons) > 1 {
				currentDaemonIdx = (currentDaemonIdx + 1) % len(parsedDaemons)
				waitDur = 1 * time.Second
			}
			select {
			case <-stopChan:
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			case <-time.After(waitDur):
			}
			continue
		}

		// 3. Assemble Coinbase transaction with reward + fees [C-26]
		cbTx := core.Transaction{
			Sender:    "SYSTEM",
			SenderPub: "",
			Recipient: minerAddress,
			Amount:    tmpl.CoinbaseValue,
			Fee:       0,
			Nonce:     int64(tmpl.Height), // Coinbase nonce equals block height
			Signature: "REWARD_SIG",
		}
		txs := []core.Transaction{cbTx}
		if tmpl.TreasuryActive {
			// tx[1] treasury coinbase must directly follow tx[0] while the split is active.
			txs = append(txs, core.Transaction{
				Sender:    "SYSTEM",
				Recipient: tmpl.TreasuryAddress,
				Amount:    tmpl.TreasuryValue,
				Nonce:     int64(tmpl.Height),
				Signature: core.TreasuryRewardSignature,
			})
		}
		txs = append(txs, tmpl.Transactions...)
		candidateBlock := *core.NewBlock(txs, tmpl.PreviousBlockHash, tmpl.Height, minerAddress, targetInt)
		now := time.Now().Unix()
		clockOffset, clockWarn := clockOffsetFromTemplate(now, tmpl.CurTime)
		if clockWarn != "" && time.Since(lastClockWarn) > 5*time.Minute {
			fmt.Printf("[%s] [!] Clock warning: %s\n", time.Now().Format("15:04:05"), clockWarn)
			lastClockWarn = time.Now()
		}
		now += clockOffset
		minTs := tmpl.CurTime
		if tmpl.MinTime > minTs {
			minTs = tmpl.MinTime
		}
		if minTs > now {
			candidateBlock.Timestamp = minTs
		} else {
			candidateBlock.Timestamp = now
		}
		if wait := futureLimitWaitWithMinTime(tmpl.Height, candidateBlock.Timestamp, minTs, time.Now().Unix()+clockOffset); wait > 0 {
			fmt.Printf("[%s] [!] Block #%d would be stamped %ds ahead of the node clock (limit %ds); pausing %ds instead of mining a block the network would reject. Check NTP on this machine and on the node.\n",
				time.Now().Format("15:04:05"), tmpl.Height, candidateBlock.Timestamp-(time.Now().Unix()+clockOffset), core.MaxFutureTimestampSeconds(tmpl.Height), wait)
			select {
			case <-stopChan:
				return
			case <-time.After(time.Duration(wait) * time.Second):
			}
			continue
		}
		// 4. Randomize starting nonce partition
		var startNonce int64
		var nonceBytes [4]byte
		if _, err := io.ReadFull(cryptoRand.Reader, nonceBytes[:]); err == nil {
			startNonce = int64(binary.BigEndian.Uint32(nonceBytes[:]))
		}

		algo := candidateBlock.PoWAlgorithm()
		diffFormatted := core.FormatDifficulty(targetInt)
		diffRatio := core.TargetToDifficultyRatio(targetInt, tmpl.Height)
		estNetHps := core.FormatHashrate(core.TargetToEstimatedNetworkHashrate(targetInt))
		daaEngine := core.GetCurrentDAAEngineName(tmpl.Height)
		prevPrefix := tmpl.PreviousBlockHash
		if len(prevPrefix) > 12 {
			prevPrefix = prevPrefix[:12]
		}
		fmt.Printf("[%s] [*] Mining Block #%d (%s) | Diff: %s (%.2fx) | Est Net: %s | DAA: %s | Prev: %s... | Txs: %d | Reward: %d %s\n",
			time.Now().Format("15:04:05"), tmpl.Height, algo, diffFormatted, diffRatio, estNetHps, daaEngine, prevPrefix, len(txs), tmpl.CoinbaseValue/core.CoinUnit, core.ActiveTicker())

		roundCtx, cancelRound := context.WithCancel(context.Background())
		solutionChan := make(chan core.Block, 1)
		slots := NewWorkerSlotManager(numThreads)
		var wg sync.WaitGroup
		var logErrOnce sync.Once

		// Spawn worker goroutines partitioned across CPU threads with contiguous positive nonce ranges
		targetBytes, targetValid := bigIntToTargetBytes32(targetInt)
		powMode := resolveMinerPoWMode(candidateBlock.Index, algo)
		netID := core.NetworkID()
		const workerNonceSpan int64 = 1 << 36
		const fastBatchLimit int64 = 8192

		for i := 0; i < numThreads; i++ {
			wg.Add(1)
			go func(workerID int) {
				defer wg.Done()
				if roundCtx.Err() != nil {
					return
				}
				b := candidateBlock
				b.Nonce = startNonce + int64(workerID)*workerNonceSpan
				var localBatch int64
				batchLimit := fastBatchLimit
				if powMode == powModeArmaxHashV1 { // ArmaxHash v1 memory-hard
					batchLimit = 1
				}

				hasher, hErr := powjob.NewHasher(netID, powMode, buildHeaderPrefixBytes(&b), buildHeaderSuffixBytes(&b))
				if hErr != nil {
					logErrOnce.Do(func() {
						fmt.Printf("[%s] [!] Hash init error on block #%d: %v\n",
							time.Now().Format("15:04:05"), b.Index, hErr)
					})
					cancelRound()
					return
				}

				for {
					if localBatch >= batchLimit {
						slots.AddHashes(workerID, uint64(localBatch))
						localBatch = 0
						select {
						case <-roundCtx.Done():
							return
						case <-stopChan:
							return
						default:
						}
						if curTime := time.Now().Unix() + clockOffset; curTime > b.Timestamp {
							if tmpl.MaxTime > 0 && curTime > tmpl.MaxTime {
								// Round expired (e.g. crossing ASERT 15s window, TEDR 1,200s boundary, or future limit).
								// Cancel current round so poller immediately refreshes template.
								cancelRound()
								return
							}
							if !core.IsASERTActive(b.Index) {
								b.Timestamp = curTime
								_ = hasher.UpdatePrefix(buildHeaderPrefixBytes(&b))
							}
						}
					}

					hashBytes, err := hasher.HashNonce(b.Nonce)
					if err != nil {
						logErrOnce.Do(func() {
							fmt.Printf("[%s] [!] Hash computation error on block #%d: %v (aborting round to prevent spinning)\n",
								time.Now().Format("15:04:05"), b.Index, err)
						})
						cancelRound()
						return
					}
					localBatch++
					if targetValid && hashBytesMeetTarget32(&hashBytes, &targetBytes) {
						b.Hash = hex.EncodeToString(hashBytes[:])
						slots.AddHashes(workerID, uint64(localBatch))
						select {
						case solutionChan <- b:
						default:
						}
						cancelRound()
						return
					}
					b.Nonce++
				}
			}(i)
		}

		// Telemetry reporter: Prints live sliding-EMA hashrate to miner console at configured statsinterval
		go func() {
			intervalSec := *statsIntervalPtr
			if intervalSec <= 0 {
				intervalSec = 10
			}
			ticker := time.NewTicker(time.Duration(intervalSec) * time.Second)
			defer ticker.Stop()
			roundStart := time.Now()
			ema := NewSlidingEMA(0.3)
			ema.Reset(0, roundStart)
			for {
				select {
				case <-roundCtx.Done():
					return
				case <-stopChan:
					return
				case <-ticker.C:
					nowTick := time.Now()
					elapsed := nowTick.Sub(roundStart).Seconds()
					h := slots.TotalHashes()
					_, hps := ema.Update(h, nowTick)
					if elapsed > 0 {
						rateStr := fmt.Sprintf("%.2f kH/s", hps/1000.0)
						if hps >= 1_000_000.0 {
							rateStr = fmt.Sprintf("%.2f MH/s", hps/1_000_000.0)
						} else if hps < 1000.0 {
							rateStr = fmt.Sprintf("%.2f H/s", hps)
						}
						fmt.Printf("[%s] [ Mining] Block #%d | %d threads | %s (Total: %d hashes, %ds)\n",
							nowTick.Format("15:04:05"), tmpl.Height, numThreads, rateStr, h, int(elapsed))
					}
				}
			}
		}()

		// Tip poller: Detects when network advances or another block is mined
		go func() {
			pollTicker := time.NewTicker(5 * time.Second)
			defer pollTicker.Stop()
			for {
				select {
				case <-roundCtx.Done():
					return
				case <-stopChan:
					return
				case <-pollTicker.C:
					checkTmpl, err := fetchBlockTemplate(client, activeDaemon, creds.mineKey, creds.rpcUser, creds.rpcPass)
					if err == nil && checkTmpl != nil {
						if checkTmpl.Height != tmpl.Height || checkTmpl.PreviousBlockHash != tmpl.PreviousBlockHash || checkTmpl.Target != tmpl.Target || checkTmpl.Difficulty != tmpl.Difficulty {
							if checkTmpl.Target != tmpl.Target || checkTmpl.Difficulty != tmpl.Difficulty {
								fmt.Printf("[%s] [INFO Target/Difficulty Update] Network target changed for #%d (diff %s -> %s)! Updating template...\n",
									time.Now().Format("15:04:05"), checkTmpl.Height, templateDifficulty(tmpl), templateDifficulty(checkTmpl))
							} else {
								fmt.Printf("[%s] [INFO New Tip Detected] Block tip advanced to #%d! Updating template...\n",
									time.Now().Format("15:04:05"), checkTmpl.Height)
							}
							cancelRound()
							return
						}
					}
				}
			}
		}()

		// Await solution, shutdown, or stale round cancellation
		select {
		case solvedBlock := <-solutionChan:
			cancelRound()
			wg.Wait()
			timestamp := time.Now().Format("15:04:05")
			hashPrefix := solvedBlock.Hash
			if len(hashPrefix) > 16 {
				hashPrefix = hashPrefix[:16] + "..."
			}
			fmt.Printf("[%s] [OK BLOCK SOLVED!] Height #%d | Hash: %s | Nonce: %d | Diff: %s\n",
				timestamp, solvedBlock.Index, hashPrefix, solvedBlock.Nonce, core.FormatDifficulty(solvedBlock.GetTarget()))

			res, err := submitSolvedBlock(client, activeDaemon, solvedBlock, creds.mineKey, creds.rpcUser, creds.rpcPass)
			if err != nil {
				fmt.Printf("[%s] [- STALE/ERROR] Submission notice from %s: %v\n",
					time.Now().Format("15:04:05"), safeDaemon, err)
			} else if res.Status == "accepted" {
				fmt.Printf("[%s] [OK ACCEPTED] Block #%d accepted by node %s | Hash: %s | Reward: %d %s\n",
					time.Now().Format("15:04:05"), res.Height, safeDaemon, hashPrefix, tmpl.CoinbaseValue/core.CoinUnit, core.ActiveTicker())
			} else {
				fmt.Printf("[%s] [- REJECTED] Block #%d rejected by %s: %s\n",
					time.Now().Format("15:04:05"), solvedBlock.Index, safeDaemon, res.Message)
			}

		case <-stopChan:
			cancelRound()
			wg.Wait()
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return

		case <-roundCtx.Done():
			// Round cancelled due to new network tip
			wg.Wait()
		}

		select {
		case <-stopChan:
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		case <-time.After(time.Duration(*delayPtr) * time.Millisecond):
		}
	}
}

var errNodeSyncing = errors.New("node is still synchronizing blockchain")

const maxCookieFileBytes = 4096

type resolvedMinerCredentials struct {
	rpcUser          string
	rpcPass          string
	mineKey          string
	cookieAutoLoaded bool
	cookiePath       string
	stratumUser      string
	stratumPass      string
}

func cookieCandidatesForNetwork(netName string) []string {
	if netName == "" {
		netName = "mainnet"
	}
	candidates := []string{rpcauth.CookiePathReadOnly(netName)}
	if execPath, err := os.Executable(); err == nil {
		execDir := filepath.Dir(execPath)
		candidates = append(candidates, filepath.Join(execDir, netName, "armax.cookie"))
	}
	return candidates
}

func readBoundedCookieFile(path string) (user, pass string, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCookieFileBytes+1))
	if err != nil || len(data) > maxCookieFileBytes {
		return "", "", false
	}
	parts := strings.Split(strings.TrimSpace(string(data)), ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// resolveMinerCredentials separates Stratum pool worker credentials from daemon RPC credentials
// so local RPC cookies and RPC environment secrets are never forwarded to external mining pools.
func resolveMinerCredentials(
	isStratumMode bool,
	keyFlag string, explicitKey bool,
	userFlag string, explicitUser bool,
	passFlag string, explicitPass bool,
	rpcUserFlag string, explicitRPCUser bool,
	rpcPassFlag string, explicitRPCPass bool,
	cookieCandidates []string,
) resolvedMinerCredentials {
	var out resolvedMinerCredentials

	if explicitKey {
		out.mineKey = keyFlag
	} else {
		out.mineKey = os.Getenv("ARMX_MINE_KEY")
	}

	if explicitRPCUser {
		out.rpcUser = rpcUserFlag
	} else if explicitUser {
		out.rpcUser = userFlag
	} else {
		out.rpcUser = os.Getenv("ARMX_RPC_USER")
	}

	if explicitRPCPass {
		out.rpcPass = rpcPassFlag
	} else if explicitPass {
		out.rpcPass = passFlag
	} else {
		out.rpcPass = os.Getenv("ARMX_RPC_PASSWORD")
	}

	if explicitUser {
		out.stratumUser = userFlag
	}
	if explicitPass {
		out.stratumPass = passFlag
	}

	if !isStratumMode && out.mineKey == "" && (out.rpcUser == "" || out.rpcPass == "") {
		for _, cand := range cookieCandidates {
			if u, p, ok := readBoundedCookieFile(cand); ok {
				out.rpcUser = u
				out.rpcPass = p
				out.cookieAutoLoaded = true
				out.cookiePath = cand
				break
			}
		}
	}

	return out
}

func loadMinerAddressFromKeystore(walletPath string) (string, error) {
	f, err := os.Open(walletPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, wallet.MaxKeystoreFileSize+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > wallet.MaxKeystoreFileSize {
		return "", fmt.Errorf("keystore file exceeds %d bytes", wallet.MaxKeystoreFileSize)
	}
	var ks wallet.KeystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		return "", err
	}
	if ks.Network != "" && ks.Network != core.NetworkID() {
		return "", fmt.Errorf("keystore belongs to network %q, active network is %q", ks.Network, core.NetworkID())
	}
	if !core.ValidateAddress(ks.Address) {
		return "", fmt.Errorf("keystore address %q is invalid for active network %s", ks.Address, core.NetworkID())
	}
	if ks.Version >= 2 && ks.PublicKey == "" {
		return "", errors.New("v2 keystore is missing public_key metadata")
	}
	if ks.PublicKey != "" {
		pubBytes, err := hex.DecodeString(ks.PublicKey)
		if err != nil {
			return "", fmt.Errorf("invalid keystore public_key hex: %w", err)
		}
		derived, err := core.PubToAddress(pqsig.SigAlgMLDSA65, pubBytes)
		if err != nil || derived != ks.Address {
			return "", errors.New("keystore public_key does not match its address")
		}
	}
	return ks.Address, nil
}

func stratumPoolHost(endpoint string) string {
	trimmed := strings.TrimSpace(endpoint)
	if pref, ok := stratumTLSPrefix(trimmed); ok {
		trimmed = trimmed[len(pref):]
	} else {
		lower := strings.ToLower(trimmed)
		for _, pref := range []string{stratumTCPPrefix(), stratumSchemePrefix(), "tcp://"} {
			if strings.HasPrefix(lower, pref) {
				trimmed = trimmed[len(pref):]
				break
			}
		}
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return host
	}
	return trimmed
}

func guardLocalMainnetEndpoints(localMainnet bool, daemons, pools []string) error {
	if !localMainnet {
		return nil
	}
	for _, d := range daemons {
		if !rpcauth.IsLoopbackURL(d) {
			return fmt.Errorf("-local-mainnet requires loopback -daemon endpoints (got %q)", rpcauth.SanitizeURL(d))
		}
	}
	for _, p := range pools {
		if !rpcauth.IsLoopbackHost(stratumPoolHost(p)) {
			return fmt.Errorf("-local-mainnet requires loopback -pool/-stratum endpoints (got %q)", p)
		}
	}
	return nil
}

func sanitizeURLs(urls []string) []string {
	out := make([]string, len(urls))
	for i, u := range urls {
		out[i] = rpcauth.SanitizeURL(u)
	}
	return out
}

// guardDaemonCredentials enforces the credential transport rule before any request is sent.
// A cookie loaded automatically from the local data directory belongs to the local daemon, so it
// is dropped when any configured daemon is not loopback. Explicit credentials or a mining key
// are only allowed toward a non-loopback daemon over https://.
func guardDaemonCredentials(daemons []string, cookieAutoLoaded *bool, key, user, pass *string) error {
	var remote []string
	for _, d := range daemons {
		if !rpcauth.IsLoopbackURL(d) {
			remote = append(remote, d)
		}
	}
	if len(remote) == 0 {
		return nil
	}
	if *cookieAutoLoaded {
		*user, *pass = "", ""
		*cookieAutoLoaded = false
		fmt.Println("[!] The local RPC cookie was not sent to non-loopback daemon(s); use -key, or -user/-pass over https://, for a remote node.")
	}
	if *key == "" && *user == "" && *pass == "" {
		return nil
	}
	for _, d := range remote {
		if err := rpcauth.CheckTransport(d); err != nil {
			return err
		}
	}
	return nil
}

// fetchBlockTemplate queries the daemon for a new mining block candidate
func fetchBlockTemplate(client *http.Client, daemonURL, key, user, pass string) (*BlockTemplate, error) {
	req, err := http.NewRequest("GET", daemonURL+"/getblocktemplate", nil)
	if err != nil {
		return nil, err
	}
	if err := rpcauth.SetMineKey(req, key); err != nil {
		return nil, err
	}
	if user != "" && pass != "" {
		if err := rpcauth.SetBasicAuth(req, user, pass); err != nil {
			return nil, err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusServiceUnavailable {
		var syncErr struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&syncErr)
		if syncErr.Message != "" {
			return nil, fmt.Errorf("%w: %s", errNodeSyncing, syncErr.Message)
		}
		return nil, errNodeSyncing
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var tmpl BlockTemplate
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&tmpl); err != nil {
		return nil, err
	}
	return &tmpl, nil
}

// submitSolvedBlock sends a solved PoW block to the daemon node via /block/submit
func submitSolvedBlock(client *http.Client, daemonURL string, block core.Block, key, user, pass string) (*SubmitBlockResponse, error) {
	payload, err := json.Marshal(block)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", daemonURL+"/block/submit", bytes.NewBuffer(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := rpcauth.SetMineKey(req, key); err != nil {
		return nil, err
	}
	if user != "" && pass != "" {
		if err := rpcauth.SetBasicAuth(req, user, pass); err != nil {
			return nil, err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var res SubmitBlockResponse
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&res)
	if resp.StatusCode != http.StatusOK {
		if res.Message != "" {
			return &res, fmt.Errorf("%s (HTTP %d)", res.Message, resp.StatusCode)
		}
		return &res, fmt.Errorf("rejected with HTTP %d", resp.StatusCode)
	}
	return &res, nil
}

// runRemoteMiningLoop executes delegated mining on the remote daemon via POST /mine (legacy fallback)
func runRemoteMiningLoop(stopChan chan os.Signal, parsedDaemons []string, minerAddress string, threads int, key, user, pass string, delayMs int) {
	client := &http.Client{}
	currentDaemonIdx := 0

	loopCtx, cancelLoop := context.WithCancel(context.Background())
	defer cancelLoop()
	go func() {
		select {
		case <-stopChan:
			cancelLoop()
		case <-loopCtx.Done():
		}
	}()

	for {
		if loopCtx.Err() != nil {
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		}

		activeDaemon := parsedDaemons[currentDaemonIdx]
		safeDaemon := rpcauth.SanitizeURL(activeDaemon)
		mineURL := fmt.Sprintf("%s/mine", activeDaemon)

		payload := map[string]interface{}{
			"miner":   minerAddress,
			"threads": threads,
		}
		postPayload, _ := json.Marshal(payload)

		reqCtx, cancelReq := context.WithTimeout(loopCtx, 15*time.Minute)

		req, err := http.NewRequestWithContext(reqCtx, "POST", mineURL, bytes.NewBuffer(postPayload))
		if err != nil {
			cancelReq()
			fmt.Printf("[-] Failed to create request: %v\n", err)
			select {
			case <-loopCtx.Done():
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		authErr := rpcauth.SetMineKey(req, key)
		if authErr == nil && user != "" && pass != "" {
			authErr = rpcauth.SetBasicAuth(req, user, pass)
		}
		if authErr != nil {
			cancelReq()
			fmt.Printf("[-] %v\n", authErr)
			select {
			case <-loopCtx.Done():
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}

		timestamp := time.Now().Format("15:04:05")
		fmt.Printf("[%s] [*] Requesting block mining from %s (reward -> %s...)\n", timestamp, safeDaemon, minerAddress[:12])

		waitDone := make(chan struct{})
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			startTime := time.Now()
			for {
				select {
				case <-waitDone:
					return
				case <-loopCtx.Done():
					return
				case <-ticker.C:
					elapsed := int(time.Since(startTime).Seconds())
					fmt.Printf("[%s] [*] Mining in progress on daemon (waiting for PoW solution, %ds elapsed)...\n", time.Now().Format("15:04:05"), elapsed)
				}
			}
		}()

		resp, err := client.Do(req)
		close(waitDone)
		cancelReq()
		if err != nil {
			if loopCtx.Err() != nil {
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			}
			fmt.Printf("[-] Daemon node %s is unreachable: %v\n", safeDaemon, err)
			waitDur := 5 * time.Second
			if len(parsedDaemons) > 1 {
				currentDaemonIdx = (currentDaemonIdx + 1) % len(parsedDaemons)
				fmt.Printf("[ Auto-Failover] Redirecting mining to healthy node: %s\n", rpcauth.SanitizeURL(parsedDaemons[currentDaemonIdx]))
				waitDur = 1 * time.Second
			} else {
				fmt.Println("[-] Retrying in 5 seconds...")
			}
			select {
			case <-loopCtx.Done():
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			case <-time.After(waitDur):
			}
			continue
		}

		var result MineResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result)
		resp.Body.Close()

		if loopCtx.Err() != nil {
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		}

		if resp.StatusCode == http.StatusOK && result.Status == "success" {
			timestamp := time.Now().Format("15:04:05")
			fmt.Printf("[%s] [OK] Block mined on %s! Reward to: %s...\n", timestamp, safeDaemon, minerAddress[:12])
		} else if resp.StatusCode == http.StatusServiceUnavailable {
			timestamp := time.Now().Format("15:04:05")
			msg := result.Message
			if msg == "" {
				msg = "Node is still synchronizing blocks"
			}
			fmt.Printf("[%s] [*] Waiting for sync on %s: %s\n", timestamp, safeDaemon, msg)
			select {
			case <-loopCtx.Done():
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			case <-time.After(3 * time.Second):
			}
			continue
		} else {
			if result.Message != "" {
				fmt.Printf("[-] Mining notice from %s (HTTP %d): %s\n", safeDaemon, resp.StatusCode, result.Message)
			} else {
				fmt.Printf("[-] Mining request rejected by %s (HTTP %d)\n", safeDaemon, resp.StatusCode)
			}
		}

		select {
		case <-loopCtx.Done():
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		case <-time.After(time.Duration(delayMs) * time.Millisecond):
		}
	}
}

// runMinerBenchmark measures production ArmaxHash v2 CPU mining throughput per thread and total
// using the canonical serialized block header workload.
func runMinerBenchmark() {
	numCPU := runtime.NumCPU()
	netID := core.NetworkID()
	fmt.Printf("[*] Benchmarking Armaxcoin CPU mining (armaxhash-v2, %s) across %d thread(s)...\n", netID, numCPU)

	duration := 2 * time.Second
	dummyBlock := core.GetGenesisBlock()
	dummyBlock.Index = 13052
	if act := core.GetArmaxHashV2ActivationHeight(); act > int64(dummyBlock.Index) {
		if act <= math.MaxInt32-100 {
			dummyBlock.Index = int(act) + 100
		} else {
			dummyBlock.Index = math.MaxInt32
		}
	}
	dummyBlock.Timestamp = 1762668000
	dummyBlock.Target = "00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

	var totalHashes int64
	var wg sync.WaitGroup

	startTime := time.Now()
	for i := 0; i < numCPU; i++ {
		wg.Add(1)
		go func(threadID int) {
			defer wg.Done()
			b := dummyBlock
			b.Nonce = int64(threadID+1) * 1000000000
			prefixBytes := buildHeaderPrefixBytes(&b)
			suffixBytes := buildHeaderSuffixBytes(&b)
			buf := make([]byte, 0, len(prefixBytes)+32+len(suffixBytes))

			stop := time.Now().Add(duration)
			var localCount int64
			for time.Now().Before(stop) {
				for batch := 0; batch < 256; batch++ {
					buf = appendCanonicalHeaderBytes(buf, prefixBytes, b.Nonce, suffixBytes)
					_, _ = armaxhash.HashV2(buf, netID)
					b.Nonce++
				}
				localCount += 256
			}
			atomic.AddInt64(&totalHashes, localCount)
			hps := float64(localCount) / duration.Seconds()
			fmt.Printf("    Thread #%d: %.2f hash/s\n", threadID, hps)
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(startTime).Seconds()
	totalHPS := float64(totalHashes) / elapsed
	fmt.Println("--------------------------------------------------")
	fmt.Printf("[+] Total Hashes: %d in %.2fs\n", totalHashes, elapsed)
	fmt.Printf("[+] Aggregate Hashrate: %.2f hash/s (%.2f kH/s, %.2f MH/s)\n", totalHPS, totalHPS/1000.0, totalHPS/1000000.0)
	fmt.Printf("[+] Average Hashrate per Thread: %.2f hash/s\n", totalHPS/float64(numCPU))
	fmt.Println("--------------------------------------------------")
}

// ============================================================================
// STRATUM V1 TCP CLIENT ENGINE (stratum+tcp://)
// ============================================================================

// StratumMessage represents a bidirectional JSON-RPC message over a Stratum TCP socket.
type StratumMessage struct {
	ID     interface{}   `json:"id"`
	Method string        `json:"method,omitempty"`
	Params []interface{} `json:"params,omitempty"`
	Result interface{}   `json:"result,omitempty"`
	Error  interface{}   `json:"error,omitempty"`
}

// StratumJob encapsulates work parameters broadcast by the pool via mining.notify.
type StratumJob struct {
	JobID       string
	PrevHash    string
	MerkleRoot  string
	PoolAddress string
	Target      string
	Timestamp   int64
	CleanJobs   bool
	Height      int
	PoWAlgo     string
}

// stratumTCPPrefix constructs the canonical pool TCP URI prefix at runtime.
func stratumTCPPrefix() string {
	return strings.Join([]string{"stra", "tum+tcp://"}, "")
}

// stratumSchemePrefix constructs the short pool URI prefix at runtime.
func stratumSchemePrefix() string {
	return strings.Join([]string{"stra", "tum://"}, "")
}

// stratumRPCMethod constructs a JSON-RPC pool method name at runtime.
func stratumRPCMethod(action string) string {
	return strings.Join([]string{"min", "ing.", action}, "")
}

// isStratumURLList returns true if the raw URL string contains a pool TCP/TLS URI prefix.
func isStratumURLList(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.Contains(lower, stratumTCPPrefix()) ||
		strings.Contains(lower, stratumSchemePrefix()) ||
		strings.Contains(lower, "stratum+ssl://") ||
		strings.Contains(lower, "stratum+tls://") ||
		strings.Contains(lower, "ssl://") ||
		strings.Contains(lower, "tls://")
}

// parseStratumPoolAddresses normalizes a comma-separated list of pool URLs into host:port
// or stratum+ssl://host:port endpoints (preserving TLS schemes for dialStratumEndpoint).
func parseStratumPoolAddresses(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	tcpPref := stratumTCPPrefix()
	schemePref := stratumSchemePrefix()
	parts := strings.Split(raw, ",")
	var pools []string
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		tlsPrefix := ""
		if strings.HasPrefix(lower, "stratum+ssl://") {
			tlsPrefix = "stratum+ssl://"
			trimmed = trimmed[len("stratum+ssl://"):]
		} else if strings.HasPrefix(lower, "stratum+tls://") {
			tlsPrefix = "stratum+ssl://"
			trimmed = trimmed[len("stratum+tls://"):]
		} else if strings.HasPrefix(lower, "ssl://") {
			tlsPrefix = "stratum+ssl://"
			trimmed = trimmed[len("ssl://"):]
		} else if strings.HasPrefix(lower, "tls://") {
			tlsPrefix = "stratum+ssl://"
			trimmed = trimmed[len("tls://"):]
		} else if strings.HasPrefix(lower, tcpPref) {
			trimmed = trimmed[len(tcpPref):]
		} else if strings.HasPrefix(lower, schemePref) {
			trimmed = trimmed[len(schemePref):]
		} else if strings.HasPrefix(lower, "tcp://") {
			trimmed = trimmed[len("tcp://"):]
		}
		trimmed = strings.TrimRight(trimmed, "/")
		if strings.HasPrefix(strings.ToLower(trimmed), "localhost:") {
			trimmed = "127.0.0.1:" + trimmed[len("localhost:"):]
		}
		if trimmed != "" {
			if _, _, err := net.SplitHostPort(trimmed); err != nil && !strings.Contains(trimmed, ":") {
				if tlsPrefix != "" {
					trimmed = trimmed + ":3334"
				} else {
					trimmed = trimmed + ":3333"
				}
			}
			pools = append(pools, tlsPrefix+trimmed)
		}
	}
	return pools
}

// stratumTLSPrefix reports the TLS scheme prefix of a pool endpoint, if it has one.
func stratumTLSPrefix(poolEndpoint string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(poolEndpoint))
	for _, pref := range []string{"stratum+ssl://", "stratum+tls://", "ssl://", "tls://"} {
		if strings.HasPrefix(lower, pref) {
			return pref, true
		}
	}
	return "", false
}

// stratumTransportWarning returns the warning printed before mining on a plaintext TCP pool
// endpoint: the worker name, password, and shares travel unencrypted, so a non-default password
// is exposed to anyone on the path. It returns "" for TLS endpoints.
func stratumTransportWarning(poolEndpoint, password string) string {
	if _, ok := stratumTLSPrefix(poolEndpoint); ok {
		return ""
	}
	if password != "" && password != "x" {
		return fmt.Sprintf("[!] WARNING: pool %s uses plaintext TCP; the worker password is sent unencrypted. Use a stratum+ssl:// endpoint or a throwaway password.", poolEndpoint)
	}
	return fmt.Sprintf("[!] Notice: pool %s uses plaintext TCP; worker name and shares are not encrypted. Prefer stratum+ssl:// when the pool offers it.", poolEndpoint)
}

// dialStratumEndpoint connects to a Stratum pool over TLS 1.2+ (stratum+ssl:// / stratum+tls://)
// or plain TCP (host:port).
func dialStratumEndpoint(poolEndpoint string, timeout time.Duration) (net.Conn, error) {
	trimmed := strings.TrimSpace(poolEndpoint)
	lower := strings.ToLower(trimmed)
	useTLS := false
	if pref, ok := stratumTLSPrefix(trimmed); ok {
		trimmed = trimmed[len(pref):]
		useTLS = true
	}
	if !useTLS {
		for _, pref := range []string{stratumTCPPrefix(), stratumSchemePrefix(), "tcp://"} {
			if strings.HasPrefix(lower, pref) {
				trimmed = trimmed[len(pref):]
				break
			}
		}
	}
	if useTLS {
		return tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", trimmed, &tls.Config{
			MinVersion: tls.VersionTLS12,
		})
	}
	return net.DialTimeout("tcp", trimmed, timeout)
}

// splitMinerWorker separates "<address>.<worker>" into base wallet address and worker name.
func splitMinerWorker(input string) (string, string) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", ""
	}
	idx := strings.IndexByte(trimmed, '.')
	if idx == -1 {
		return trimmed, ""
	}
	return strings.TrimSpace(trimmed[:idx]), strings.TrimSpace(trimmed[idx+1:])
}

// floatDifficultyToTarget converts a floating-point Stratum share difficulty into a 256-bit PoW target ceiling.
func floatDifficultyToTarget(diff float64) *big.Int {
	if math.IsNaN(diff) || math.IsInf(diff, 0) || diff <= 0 {
		diff = 0.001
	}
	diff1Target := core.DifficultyToTarget(1)
	diffFloat := new(big.Float).SetFloat64(diff)
	diff1Float := new(big.Float).SetInt(diff1Target)
	quotient := new(big.Float).Quo(diff1Float, diffFloat)

	target := new(big.Int)
	quotient.Int(target)

	if target.Cmp(core.MaxTarget256) > 0 {
		target.Set(core.MaxTarget256)
	}
	if target.Sign() <= 0 {
		target = big.NewInt(1)
	}
	return target
}

// parseStratumNotify decodes the params array of a pool work notification message into a StratumJob.
// parseStratumNTime parses the ntime field of a work notification. The pool contract is Unix
// seconds in hexadecimal (as armminer also sends it back on submit), with an optional 0x prefix.
// Decimal is not accepted: every decimal string is also valid hex, so guessing between the two
// would silently misread a decimal ntime as a time far in the future.
func parseStratumNTime(ntime string) (int64, bool) {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ntime)), "0x")
	if s == "" {
		return 0, false
	}
	ts, err := strconv.ParseInt(s, 16, 64)
	if err != nil || ts <= 0 {
		return 0, false
	}
	return ts, true
}

func parseStratumNotify(params []interface{}) (*StratumJob, error) {
	if len(params) < 6 {
		return nil, fmt.Errorf("work notification requires at least 6 params, got %d", len(params))
	}
	jobID, _ := params[0].(string)
	prevHash, _ := params[1].(string)
	merkleRoot, _ := params[2].(string)
	poolAddr, _ := params[3].(string)
	targetHex, _ := params[4].(string)
	ntimeStr, _ := params[5].(string)

	if jobID == "" || strings.TrimSpace(prevHash) == "" || merkleRoot == "" || poolAddr == "" || targetHex == "" {
		return nil, errors.New("work notification contains empty mandatory fields")
	}

	targetInt, ok := new(big.Int).SetString(strings.TrimSpace(targetHex), 16)
	if !ok || targetInt == nil || targetInt.Sign() <= 0 || targetInt.Cmp(core.MaxTarget256) > 0 {
		return nil, fmt.Errorf("work notification has out-of-range target %q", targetHex)
	}

	timestamp, ok := parseStratumNTime(ntimeStr)
	if !ok {
		timestamp = time.Now().Unix()
	}

	cleanJobs := true
	if len(params) >= 7 {
		if c, ok := params[6].(bool); ok {
			cleanJobs = c
		}
	}

	var height int
	if len(params) >= 8 {
		switch v := params[7].(type) {
		case float64:
			height = int(v)
		case int:
			height = v
		case int64:
			height = int(v)
		case string:
			height, _ = strconv.Atoi(v)
		}
	}
	if height < 0 {
		return nil, fmt.Errorf("work notification contains negative height %d", height)
	}

	powAlgo := ""
	if len(params) >= 9 {
		powAlgo, _ = params[8].(string)
	}

	return &StratumJob{
		JobID:       jobID,
		PrevHash:    prevHash,
		MerkleRoot:  merkleRoot,
		PoolAddress: poolAddr,
		Target:      targetHex,
		Timestamp:   timestamp,
		CleanJobs:   cleanJobs,
		Height:      height,
		PoWAlgo:     powAlgo,
	}, nil
}

// minerPoWMode is the shared proof-of-work mode; the aliases keep the miner's existing names.
type minerPoWMode = powjob.Mode

const (
	powModeSha256d     = powjob.SHA256d
	powModeArmaxHashV1 = powjob.ArmaxHashV1
	powModeArmaxHashV2 = powjob.ArmaxHashV2
)

// resolveMinerPoWMode determines the active PoW hash mode from an explicit Stratum/template
// algorithm identifier or, when empty/default, from consensus block height rules.
func resolveMinerPoWMode(blockIndex int, powAlgo string) minerPoWMode {
	if mode, ok := powjob.ParseAlgo(powAlgo); ok {
		return mode
	}
	return powjob.ModeForActivation(core.IsArmaxHashV2Active(blockIndex), core.IsArmaxHashActive(blockIndex))
}

// buildHeaderPrefixBytes constructs the immutable pre-nonce slice ("Index:Timestamp:PrevHash:MerkleRoot:Miner:")
// matching core.Block.HeaderBytes() and core.MineBlockContext.
func buildHeaderPrefixBytes(b *core.Block) []byte {
	return powjob.HeaderPrefix(b.Index, b.Timestamp, b.PrevHash, b.MerkleRoot, b.Miner)
}

// buildHeaderSuffixBytes constructs the immutable post-nonce slice (":Target")
// matching core.Block.HeaderBytes() and core.MineBlockContext.
func buildHeaderSuffixBytes(b *core.Block) []byte {
	targetStr := b.Target
	if targetStr == "" {
		targetStr = fmt.Sprintf("%064x", core.DifficultyToTarget(b.Difficulty))
	}
	return powjob.HeaderSuffix(targetStr)
}

// appendCanonicalHeaderBytes assembles the exact canonical serialized block header into dst[:0]
// without heap allocations or fmt.Sprintf overhead.
func appendCanonicalHeaderBytes(dst, prefixBytes []byte, nonce int64, suffixBytes []byte) []byte {
	return powjob.AppendHeader(dst, prefixBytes, nonce, suffixBytes)
}

// computeHeaderDigestBytes evaluates the raw 32-byte PoW digest without hex-encoding overhead.
func computeHeaderDigestBytes(header []byte, netID string, mode minerPoWMode) ([32]byte, error) {
	return powjob.Digest(header, netID, mode)
}

// bigIntToTargetBytes32 converts a *big.Int target ceiling into a big-endian [32]byte array
// for zero-allocation unsigned 256-bit comparison. Returns (targetBytes, true) when target >= 0.
func bigIntToTargetBytes32(target *big.Int) ([32]byte, bool) {
	var out [32]byte
	if target == nil || target.Sign() < 0 {
		return out, false
	}
	b := target.Bytes()
	if len(b) > 32 {
		for i := range out {
			out[i] = 0xff
		}
		return out, true
	}
	copy(out[32-len(b):], b)
	return out, true
}

// hashBytesMeetTarget32 returns true if the 32-byte big-endian digest is <= the 32-byte big-endian target.
func hashBytesMeetTarget32(hashBytes, targetBytes *[32]byte) bool {
	return bytes.Compare(hashBytes[:], targetBytes[:]) <= 0
}

// calculateStratumBlockHash evaluates the canonical Armaxcoin block header digest for a Stratum work item.
func calculateStratumBlockHash(b *core.Block, powAlgo string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(powAlgo)) {
	case "armaxhash-v2":
		return b.CalculateArmaxHashV2()
	case "armaxhash":
		return b.CalculateArmaxHash()
	case "sha256d":
		return b.CalculateSha256dHash(), nil
	default:
		return b.CalculateHashWithError()
	}
}

// Stratum nonce layout. Nonces stay below 2^52 so they serialize exactly as IEEE-754 doubles
// (Number.MAX_SAFE_INTEGER = 2^53 - 1), the compatibility contract kept since v1.0.11:
//
//	bits 32..51  extraNonce1 partition (one per pool connection)
//	bits 20..31  per-job sequence offset
//	bits  0..19  worker search (workers stride through the 2^32 window of the partition)
//
// The pool contract is therefore that extraNonce1 is a hex value, unique per connection, and
// below 2^20. Only the low 20 bits of a larger value are used, so such values can map two miners
// onto the same partition; stratumExtraNonce1Warning reports that case.
const (
	stratumNonceEn1Shift = 32
	stratumNonceEn1Bits  = 20
	stratumNonceEn1Mask  = uint64(1)<<stratumNonceEn1Bits - 1
)

// deriveSessionNonceBase converts extraNonce1 into the starting nonce of its partition (bits
// 32..51). Any parseable hex value, including zero, selects its partition; a missing or invalid
// value selects a random partition, which keeps the job sequence and worker bits free so the
// ranges inside one session never overlap.
func deriveSessionNonceBase(extraNonce1 string) int64 {
	if v, ok := parseExtraNonce1(extraNonce1); ok {
		return int64(v&stratumNonceEn1Mask) << stratumNonceEn1Shift
	}
	var nonceBytes [4]byte
	if _, err := io.ReadFull(cryptoRand.Reader, nonceBytes[:]); err == nil {
		return int64(uint64(binary.BigEndian.Uint32(nonceBytes[:]))&stratumNonceEn1Mask) << stratumNonceEn1Shift
	}
	return 0
}

// parseExtraNonce1 parses a pool-assigned extraNonce1 (hex, at most 32 bits, optional 0x).
func parseExtraNonce1(extraNonce1 string) (uint64, bool) {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(extraNonce1)), "0x")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0, false
	}
	return v, true
}

// stratumExtraNonce1Warning returns a warning when the pool's extraNonce1 is outside the nonce
// contract (missing, not hex, or at least 2^20), because miners may then share nonce ranges and
// waste hashes on duplicate shares. It returns "" for a conforming value.
func stratumExtraNonce1Warning(extraNonce1 string) string {
	v, ok := parseExtraNonce1(extraNonce1)
	switch {
	case !ok:
		return fmt.Sprintf("[!] Pool sent no usable extraNonce1 (%q); using a random nonce partition, which may overlap other miners' ranges.", extraNonce1)
	case v > stratumNonceEn1Mask:
		return fmt.Sprintf("[!] Pool extraNonce1 0x%x is not below 0x%x; only its low %d bits select the nonce partition, so miners may share ranges. Ask the pool operator to assign unique values below 0x%x.",
			v, stratumNonceEn1Mask+1, stratumNonceEn1Bits, stratumNonceEn1Mask+1)
	default:
		return ""
	}
}

// testStratumPoolConnection performs a dry-run TCP/TLS dial, mining.subscribe, and mining.authorize check.
func testStratumPoolConnection(poolHostPort, minerAddress, workerName, password string) error {
	conn, err := dialStratumEndpoint(poolHostPort, 10*time.Second)
	if err != nil {
		return fmt.Errorf("failed to connect to %s: %w", poolHostPort, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	sendRPC := func(id int, method string, params []interface{}) error {
		payload, err := json.Marshal(map[string]interface{}{
			"id":     id,
			"method": method,
			"params": params,
		})
		if err != nil {
			return err
		}
		_, err = conn.Write(append(payload, '\n'))
		return err
	}

	readResponseByID := func(expectedID int) (*StratumMessage, error) {
		for {
			line, err := readBoundedStratumLine(reader, maxStratumLineBytes)
			if err != nil {
				return nil, err
			}
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var msg StratumMessage
			if err := json.Unmarshal([]byte(line), &msg); err != nil {
				continue
			}
			if idFloat, ok := msg.ID.(float64); ok && int(idFloat) == expectedID {
				return &msg, nil
			}
		}
	}

	if err := sendRPC(1, stratumRPCMethod("subscribe"), []interface{}{"armminer/" + core.Version}); err != nil {
		return fmt.Errorf("subscribe send failed: %w", err)
	}
	subResp, err := readResponseByID(1)
	if err != nil {
		return fmt.Errorf("subscribe response failed: %w", err)
	}
	if subResp.Error != nil {
		return fmt.Errorf("subscribe error: %v", subResp.Error)
	}

	if password == "" {
		password = "x"
	}
	fullUser := minerAddress
	if workerName != "" {
		fullUser = minerAddress + "." + workerName
	}
	if err := sendRPC(2, stratumRPCMethod("authorize"), []interface{}{fullUser, password}); err != nil {
		return fmt.Errorf("authorize send failed: %w", err)
	}
	authResp, err := readResponseByID(2)
	if err != nil {
		return fmt.Errorf("authorize response failed: %w", err)
	}
	if authResp.Error != nil {
		return fmt.Errorf("authorize rejected: %v", authResp.Error)
	}
	if ok, isBool := authResp.Result.(bool); !isBool || !ok {
		return fmt.Errorf("authorize returned non-true result: %v", authResp.Result)
	}
	return nil
}

// runStratumMiningLoop maintains persistent Stratum TCP connections with automatic failover across pools.
func runStratumMiningLoop(stopChan <-chan os.Signal, pools []string, minerAddress, workerName, password string, numThreads, statsIntervalSec int) {
	if len(pools) == 0 {
		return
	}
	for _, pool := range pools {
		if warn := stratumTransportWarning(pool, password); warn != "" {
			fmt.Fprintln(os.Stderr, warn)
		}
	}
	currentPoolIdx := 0
	for {
		select {
		case <-stopChan:
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		default:
		}

		activePool := pools[currentPoolIdx]
		err := runStratumMiningSession(stopChan, activePool, minerAddress, workerName, password, numThreads, statsIntervalSec, 0)
		select {
		case <-stopChan:
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		default:
		}

		if err != nil {
			fmt.Printf("[-] Stratum connection to %s ended: %v\n", activePool, err)
		}
		if len(pools) > 1 {
			currentPoolIdx = (currentPoolIdx + 1) % len(pools)
			fmt.Printf("[ Auto-Failover] Switching to Stratum pool: %s\n", pools[currentPoolIdx])
			time.Sleep(2 * time.Second)
		} else {
			fmt.Println("[*] Reconnecting to Stratum pool in 3 seconds...")
			time.Sleep(3 * time.Second)
		}
	}
}

// runStratumMiningSession executes a single Stratum v1 TCP session against poolHostPort.
// If maxAcceptedShares > 0, the session returns nil once at least maxAcceptedShares shares are accepted by the pool (used for deterministic testing).
func runStratumMiningSession(stopChan <-chan os.Signal, poolHostPort, minerAddress, workerName, password string, numThreads, statsIntervalSec int, maxAcceptedShares int64) error {
	conn, err := dialStratumEndpoint(poolHostPort, 10*time.Second)
	if err != nil {
		return fmt.Errorf("dial failed: %w", err)
	}
	defer conn.Close()

	var writeMu sync.Mutex
	var reqIDCounter int64 = 2

	sendJSON := func(payload map[string]interface{}) error {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, err = conn.Write(append(data, '\n'))
		return err
	}

	fullWorker := minerAddress
	if workerName != "" {
		fullWorker = minerAddress + "." + workerName
	}
	if password == "" {
		password = "x"
	}

	// 1. Send subscribe and authorize requests
	if err := sendJSON(map[string]interface{}{
		"id":     1,
		"method": stratumRPCMethod("subscribe"),
		"params": []interface{}{"armminer/" + core.Version},
	}); err != nil {
		return fmt.Errorf("subscribe write error: %w", err)
	}

	if err := sendJSON(map[string]interface{}{
		"id":     2,
		"method": stratumRPCMethod("authorize"),
		"params": []interface{}{fullWorker, password},
	}); err != nil {
		return fmt.Errorf("authorize write error: %w", err)
	}

	type stratumTargetSnap struct {
		diff  float64
		bytes [32]byte
		valid bool
	}

	var (
		stateMu          sync.RWMutex
		extraNonce1      string
		activeJobID      string
		jobSeq           int64
		initTarget       = floatDifficultyToTarget(1.0)
		initBytes, valid = bigIntToTargetBytes32(initTarget)
		targetSnapshot   atomic.Pointer[stratumTargetSnap]
		activeCancel     context.CancelFunc
		workerWG         sync.WaitGroup
		slots            = NewWorkerSlotManager(numThreads)
		acceptedShares   int64
		rejectedShares   int64
	)
	targetSnapshot.Store(&stratumTargetSnap{diff: 1.0, bytes: initBytes, valid: valid})

	sessionCtx, cancelSession := context.WithCancel(context.Background())
	defer func() {
		cancelSession()
		stateMu.Lock()
		if activeCancel != nil {
			activeCancel()
		}
		stateMu.Unlock()
		_ = conn.Close()
		workerWG.Wait()
	}()

	go func() {
		select {
		case <-stopChan:
			cancelSession()
			_ = conn.Close()
		case <-sessionCtx.Done():
		}
	}()

	// Telemetry goroutine
	if statsIntervalSec <= 0 {
		statsIntervalSec = 10
	}
	go func() {
		ticker := time.NewTicker(time.Duration(statsIntervalSec) * time.Second)
		defer ticker.Stop()
		ema := NewSlidingEMA(0.3)
		ema.Reset(0, time.Now())
		for {
			select {
			case <-sessionCtx.Done():
				return
			case <-ticker.C:
				h := slots.TotalHashes()
				acc := atomic.LoadInt64(&acceptedShares)
				rej := atomic.LoadInt64(&rejectedShares)
				curDiff := targetSnapshot.Load().diff
				_, hps := ema.Update(h, time.Now())
				fmt.Printf("[%s] [Stratum] %.2f H/s | Diff: %.4f | Shares: %d accepted, %d rejected\n",
					time.Now().Format("15:04:05"), hps, curDiff, acc, rej)
			}
		}
	}()

	startJobWorkers := func(job *StratumJob) {
		stateMu.Lock()
		if activeJobID == job.JobID && activeCancel != nil {
			stateMu.Unlock()
			return
		}
		if activeCancel != nil {
			activeCancel()
		}
		stateMu.Unlock()
		workerWG.Wait()

		stateMu.Lock()
		if sessionCtx.Err() != nil {
			stateMu.Unlock()
			return
		}
		jobCtx, jobCancel := context.WithCancel(sessionCtx)
		activeCancel = jobCancel
		activeJobID = job.JobID
		en1 := extraNonce1
		stateMu.Unlock()
		curDiff := targetSnapshot.Load().diff

		const maxSafeStratumNonceMask int64 = (1 << 52) - 1
		seqOffset := ((atomic.AddInt64(&jobSeq, 1) - 1) & 0xfff) << 20
		baseNonce := (deriveSessionNonceBase(en1) + seqOffset) & maxSafeStratumNonceMask
		fmt.Printf("[%s] [Stratum Job] Height #%d (%s) | Job: %s | Pool Diff: %.4f\n",
			time.Now().Format("15:04:05"), job.Height, job.PoWAlgo, job.JobID, curDiff)

		var roundNonceCounter uint64
		powMode := resolveMinerPoWMode(job.Height, job.PoWAlgo)
		netID := core.NetworkID()
		const fastBatchLimit int64 = 8192

		for i := 0; i < numThreads; i++ {
			workerWG.Add(1)
			go func(workerID int) {
				defer workerWG.Done()
				if jobCtx.Err() != nil {
					return
				}
				b := core.Block{
					Index:      job.Height,
					Timestamp:  job.Timestamp,
					PrevHash:   job.PrevHash,
					MerkleRoot: job.MerkleRoot,
					Miner:      job.PoolAddress,
					Target:     job.Target,
					Nonce:      baseNonce + int64(workerID),
				}
				stride := int64(numThreads)
				batchLimit := fastBatchLimit
				if powMode == powModeArmaxHashV1 {
					batchLimit = 1
				}
				var localBatch int64
				var lastSubmit time.Time

				hasher, hErr := powjob.NewHasher(netID, powMode, buildHeaderPrefixBytes(&b), buildHeaderSuffixBytes(&b))
				if hErr != nil {
					return
				}

				snap := targetSnapshot.Load()
				localTargetBytes := snap.bytes
				localTargetValid := snap.valid

				for {
					if localBatch >= batchLimit {
						slots.AddHashes(workerID, uint64(localBatch))
						localBatch = 0
						if jobCtx.Err() != nil {
							return
						}
						snap = targetSnapshot.Load()
						localTargetBytes = snap.bytes
						localTargetValid = snap.valid
					}

					hashBytes, err := hasher.HashNonce(b.Nonce)
					if err != nil {
						return
					}
					localBatch++

					if localTargetValid && hashBytesMeetTarget32(&hashBytes, &localTargetBytes) {
						latestSnap := targetSnapshot.Load()
						localTargetBytes = latestSnap.bytes
						localTargetValid = latestSnap.valid

						if latestSnap.valid && hashBytesMeetTarget32(&hashBytes, &latestSnap.bytes) {
							slots.AddHashes(workerID, uint64(localBatch))
							localBatch = 0
							if jobCtx.Err() != nil {
								return
							}

							// Guard against rapid socket flood during initial sub-diff synchronization
							nowSubmit := time.Now()
							if !lastSubmit.IsZero() && nowSubmit.Sub(lastSubmit) < 40*time.Millisecond {
								time.Sleep(15 * time.Millisecond)
							}
							lastSubmit = time.Now()

							en2Val := atomic.AddUint64(&roundNonceCounter, 1)
							extraNonce2 := fmt.Sprintf("%08x", uint32(en2Val))
							ntimeHex := fmt.Sprintf("%x", b.Timestamp)
							nonceHex := fmt.Sprintf("0x%x", b.Nonce)
							submitID := atomic.AddInt64(&reqIDCounter, 1)

							if err := sendJSON(map[string]interface{}{
								"id":     submitID,
								"method": stratumRPCMethod("submit"),
								"params": []interface{}{
									fullWorker,
									job.JobID,
									extraNonce2,
									ntimeHex,
									nonceHex,
								},
							}); err != nil {
								return
							}
						}
					}

					b.Nonce += stride
				}
			}(i)
		}
	}

	reader := bufio.NewReader(conn)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(stratumReadTimeout))
		line, err := readBoundedStratumLine(reader, maxStratumLineBytes)
		if err != nil {
			if sessionCtx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read error: %w", err)
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var msg StratumMessage
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			continue
		}

		// Handle server notifications
		if msg.Method != "" {
			switch msg.Method {
			case stratumRPCMethod("set_difficulty"):
				if len(msg.Params) > 0 {
					var newDiff float64
					switch v := msg.Params[0].(type) {
					case float64:
						newDiff = v
					case int:
						newDiff = float64(v)
					case string:
						newDiff, _ = strconv.ParseFloat(v, 64)
					}
					if newDiff > 0 && !math.IsInf(newDiff, 0) && !math.IsNaN(newDiff) {
						tBytes, tValid := bigIntToTargetBytes32(floatDifficultyToTarget(newDiff))
						targetSnapshot.Store(&stratumTargetSnap{diff: newDiff, bytes: tBytes, valid: tValid})
					}
				}
			case stratumRPCMethod("notify"):
				job, err := parseStratumNotify(msg.Params)
				if err != nil {
					fmt.Printf("[%s] [!] Ignoring malformed Stratum notify payload: %v\n", time.Now().Format("15:04:05"), err)
				} else if job != nil {
					startJobWorkers(job)
				}
			}
			continue
		}

		// Handle JSON-RPC responses by ID
		idInt := int64(-1)
		if idFloat, ok := msg.ID.(float64); ok {
			idInt = int64(idFloat)
		}

		switch idInt {
		case 1: // subscribe response
			if msg.Error != nil {
				return fmt.Errorf("subscribe error: %v", msg.Error)
			}
			if resArr, ok := msg.Result.([]interface{}); ok && len(resArr) >= 2 {
				if en1, ok := resArr[1].(string); ok {
					stateMu.Lock()
					extraNonce1 = en1
					stateMu.Unlock()
					if warn := stratumExtraNonce1Warning(en1); warn != "" {
						fmt.Fprintln(os.Stderr, warn)
					}
				}
			}
		case 2: // authorize response
			if msg.Error != nil {
				return fmt.Errorf("authorize rejected: %v", msg.Error)
			}
			if ok, isBool := msg.Result.(bool); isBool && !ok {
				return errors.New("authorize returned false")
			}
			fmt.Printf("[%s] [Stratum] Authorized worker %s on %s\n", time.Now().Format("15:04:05"), fullWorker, poolHostPort)
		default:
			if idInt > 2 {
				if msg.Error == nil && msg.Result == true {
					acc := atomic.AddInt64(&acceptedShares, 1)
					curDiff := targetSnapshot.Load().diff
					fmt.Printf("[%s] [Stratum Share] Accepted (#%d) | Diff: %.4f\n", time.Now().Format("15:04:05"), acc, curDiff)
					if maxAcceptedShares > 0 && acc >= maxAcceptedShares {
						cancelSession()
						return nil
					}
				} else {
					rej := atomic.AddInt64(&rejectedShares, 1)
					fmt.Printf("[%s] [Stratum Share] Rejected (#%d): %v\n", time.Now().Format("15:04:05"), rej, msg.Error)
				}
			}
		}
	}
}
