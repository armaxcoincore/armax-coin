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

// ClockSkewWarnSeconds is the local-versus-node clock difference above which the miner warns.
// Blocks always carry the node's time (see newCandidateBlock); the local clock only serves to judge
// whether that time is too far in the future.
const ClockSkewWarnSeconds = 60

// clockOffsetFromTemplate returns the number of seconds to add to the local clock to estimate the
// node clock reported in the template (curtime). A local clock that is ahead of the node by more
// than ClockSkewWarnSeconds is corrected. A clock that is behind is left alone: the template
// curtime can be raised by the node's minimum-valid-timestamp rule, so the difference may come from
// a forward-stamped chain tip and not from this machine.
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

const maxStratumLineBytes = 64 * 1024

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

// validateMinedBlockTemplate checks a template against the rules this miner knows for its height and
// returns the target. A daemon with other rules, by mistake or on purpose, would have the miner work
// on blocks that the network rejects, or pay a treasury address of the daemon's choice.
func validateMinedBlockTemplate(tmpl *BlockTemplate) (*big.Int, error) {
	if tmpl == nil {
		return nil, errors.New("block template is nil")
	}
	if tmpl.Height < 0 {
		return nil, fmt.Errorf("invalid negative block template height %d", tmpl.Height)
	}
	// The previous hash becomes part of the header, where a hash is 64 lowercase hex characters,
	// the same form as a target.
	if !core.IsCanonicalTargetHex(tmpl.PreviousBlockHash) {
		return nil, fmt.Errorf("previousblockhash is not 64 lowercase hex characters: %.80q", tmpl.PreviousBlockHash)
	}
	if tmpl.CurTime <= 0 {
		return nil, fmt.Errorf("invalid block template curtime %d", tmpl.CurTime)
	}
	if tmpl.MaxTime > 0 && tmpl.MaxTime < max(tmpl.CurTime, tmpl.MinTime) {
		return nil, fmt.Errorf("block template maxtime %d is earlier than its curtime %d or mintime %d", tmpl.MaxTime, tmpl.CurTime, tmpl.MinTime)
	}
	if tmpl.CoinbaseValue < 0 || tmpl.CoinbaseValue > core.MaxSupply {
		return nil, fmt.Errorf("coinbase value %d is outside 0..%d", tmpl.CoinbaseValue, core.MaxSupply)
	}
	if want := core.IsTreasurySplitActive(tmpl.Height); tmpl.TreasuryActive != want {
		return nil, fmt.Errorf("treasury_active is %v for block #%d, but the rules of this miner say %v", tmpl.TreasuryActive, tmpl.Height, want)
	}
	if tmpl.TreasuryActive {
		if tmpl.TreasuryAddress != core.GetTreasuryAddress() {
			return nil, fmt.Errorf("treasury_address %.100q is not the treasury of %s", tmpl.TreasuryAddress, core.NetworkID())
		}
		if tmpl.TreasuryValue <= 0 || tmpl.TreasuryValue > core.MaxSupply {
			return nil, fmt.Errorf("treasury_value %d is outside 1..%d", tmpl.TreasuryValue, core.MaxSupply)
		}
	}
	// Daemons before the pow_algo field leave it empty.
	if want := core.GetCurrentPoWAlgo(tmpl.Height); tmpl.PoWAlgo != "" && tmpl.PoWAlgo != want {
		return nil, fmt.Errorf("pow_algo %.40q does not match %q, the algorithm of block #%d", tmpl.PoWAlgo, want, tmpl.Height)
	}
	trimmedTarget := strings.TrimSpace(tmpl.Target)
	if len(trimmedTarget) > 64 {
		return nil, fmt.Errorf("block template target has %d characters, want at most 64", len(trimmedTarget))
	}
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
	delayPtr := flag.Int("delay", 2000, "Pause after a solved block or a failed round in milliseconds")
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

	if *benchPtr {
		benchThreads, usingPhysicalDefault := GetOptimalCPUWorkerThreads(*threadsPtr)
		if benchThreads < 1 {
			benchThreads = 1
		}
		if usingPhysicalDefault {
			fmt.Printf("[+] CPU Threads      : %d physical core(s) auto-selected from %d logical cores (override with -threads N)\n", benchThreads, runtime.NumCPU())
		}
		runMinerBenchmark(benchThreads)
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
		if daemon := normalizeDaemonURL(d); daemon != "" {
			parsedDaemons = append(parsedDaemons, daemon)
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
		var info map[string]interface{}
		body, err := queryDaemon(context.Background(), client, activeDaemon+"/getmininginfo", daemonAuth{user: creds.rpcUser, pass: creds.rpcPass}, maxStatusResponseBytes)
		if err == nil {
			err = json.Unmarshal(body, &info)
		}
		if err != nil {
			fmt.Printf("[-] Failed to query mining info from %s: %v\n", safeDaemon, err)
			os.Exit(1)
		}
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
		tmpl, err := fetchBlockTemplate(context.Background(), client, activeDaemon, creds.mineKey, creds.rpcUser, creds.rpcPass)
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
		fmt.Printf("  Block Reward      : %s (%d Armoids)\n", core.FormatAmountWithTicker(tmpl.CoinbaseValue, core.NetworkID()), tmpl.CoinbaseValue)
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
			tmpl, err := fetchBlockTemplate(context.Background(), client, parsedDaemons[0], creds.mineKey, creds.rpcUser, creds.rpcPass)
			if err == nil {
				_, err = validateMinedBlockTemplate(tmpl)
			}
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
		var txs []core.Transaction
		body, err := queryDaemon(context.Background(), client, activeDaemon+"/mempool", daemonAuth{user: creds.rpcUser, pass: creds.rpcPass}, maxBlockResponseBytes)
		if err == nil {
			txs, err = decodeMempool(body)
		}
		if err != nil {
			fmt.Printf("[-] Failed to query mempool from %s: %v\n", safeDaemon, err)
			os.Exit(1)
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

	delayMs := clampDelayMs(*delayPtr)
	if *delayPtr < 0 {
		fmt.Fprintf(os.Stderr, "[!] Warning: negative -delay (%d ms) clamped to 0 ms\n", *delayPtr)
	}

	// Branch: Delegated remote mining mode (POST /mine)
	if *remotePtr {
		runRemoteMiningLoop(stopChan, parsedDaemons, minerAddress, numThreads, creds.mineKey, creds.rpcUser, creds.rpcPass, delayMs)
		return
	}

	// Default: Standard local CPU mining engine (getblocktemplate + local hashing + submitblock)
	auth := daemonAuth{mineKey: creds.mineKey, user: creds.rpcUser, pass: creds.rpcPass}
	newSoloMiner(client, parsedDaemons, auth, minerAddress, numThreads,
		time.Duration(*statsIntervalPtr)*time.Second, time.Duration(delayMs)*time.Millisecond).run(stopChan)
}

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

var (
	remoteFailoverWait = 1 * time.Second
	remoteSyncWait     = 3 * time.Second
)

func clampDelayMs(delayMs int) int {
	if delayMs < 0 {
		return 0
	}
	return delayMs
}

func shortAddressLabel(addr string, maxLen int) string {
	if maxLen <= 0 || len(addr) <= maxLen {
		return addr
	}
	return addr[:maxLen] + "..."
}

func newRemoteMiningHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

// runRemoteMiningLoop executes delegated mining on the remote daemon via POST /mine (legacy fallback)
func runRemoteMiningLoop(stopChan chan os.Signal, parsedDaemons []string, minerAddress string, threads int, key, user, pass string, delayMs int) {
	runRemoteMiningLoopWithClient(stopChan, newRemoteMiningHTTPClient(), parsedDaemons, minerAddress, threads, key, user, pass, delayMs)
}

func runRemoteMiningLoopWithClient(stopChan <-chan os.Signal, client *http.Client, parsedDaemons []string, minerAddress string, threads int, key, user, pass string, delayMs int) {
	if len(parsedDaemons) == 0 {
		return
	}
	if client == nil {
		client = newRemoteMiningHTTPClient()
	}
	delayMs = clampDelayMs(delayMs)
	addrLabel := shortAddressLabel(minerAddress, 12)
	currentDaemonIdx := 0

	loopCtx, cancelLoop := context.WithCancel(context.Background())
	var sigWG sync.WaitGroup
	sigWG.Add(1)
	go func() {
		defer sigWG.Done()
		select {
		case <-stopChan:
			cancelLoop()
		case <-loopCtx.Done():
		}
	}()
	defer func() {
		cancelLoop()
		sigWG.Wait()
	}()

	for {
		if loopCtx.Err() != nil {
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		}

		activeDaemon := parsedDaemons[currentDaemonIdx]
		safeDaemon := rpcauth.SanitizeURL(activeDaemon)
		postPayload, _ := json.Marshal(map[string]interface{}{
			"miner":   minerAddress,
			"threads": threads,
		})

		reqCtx, cancelReq := context.WithTimeout(loopCtx, 15*time.Minute)

		timestamp := time.Now().Format("15:04:05")
		fmt.Printf("[%s] [*] Requesting block mining from %s (reward -> %s)\n", timestamp, safeDaemon, addrLabel)

		waitDone := make(chan struct{})
		var progressWG sync.WaitGroup
		progressWG.Add(1)
		go func() {
			defer progressWG.Done()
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

		// The response to a successful request carries the mined block.
		status, body, err := callDaemon(reqCtx, client, http.MethodPost, activeDaemon+"/mine", postPayload,
			daemonAuth{mineKey: key, user: user, pass: pass}, maxBlockResponseBytes)
		close(waitDone)
		progressWG.Wait()
		cancelReq()
		if err != nil {
			if loopCtx.Err() != nil {
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			}
			fmt.Printf("[-] Daemon node %s cannot be used: %v\n", safeDaemon, err)
			waitDur := 5 * time.Second
			if len(parsedDaemons) > 1 {
				currentDaemonIdx = (currentDaemonIdx + 1) % len(parsedDaemons)
				fmt.Printf("[ Auto-Failover] Redirecting mining to healthy node: %s\n", rpcauth.SanitizeURL(parsedDaemons[currentDaemonIdx]))
				waitDur = remoteFailoverWait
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
		_ = json.Unmarshal(body, &result)

		if loopCtx.Err() != nil {
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		}

		if status == http.StatusOK && result.Status == "success" {
			timestamp := time.Now().Format("15:04:05")
			fmt.Printf("[%s] [OK] Block mined on %s! Reward to: %s\n", timestamp, safeDaemon, addrLabel)
		} else if status == http.StatusServiceUnavailable {
			timestamp := time.Now().Format("15:04:05")
			msg := result.Message
			if msg == "" {
				msg = "Node is still synchronizing blocks"
			}
			fmt.Printf("[%s] [*] Waiting for sync on %s: %s\n", timestamp, safeDaemon, msg)
			waitDur := remoteSyncWait
			if len(parsedDaemons) > 1 {
				currentDaemonIdx = (currentDaemonIdx + 1) % len(parsedDaemons)
				fmt.Printf("[ Auto-Failover] Switching to healthy node: %s\n", rpcauth.SanitizeURL(parsedDaemons[currentDaemonIdx]))
				waitDur = remoteFailoverWait
			}
			select {
			case <-loopCtx.Done():
				fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
				return
			case <-time.After(waitDur):
			}
			continue
		} else if status >= http.StatusInternalServerError {
			if result.Message != "" {
				fmt.Printf("[-] Mining server error from %s (HTTP %d): %s\n", safeDaemon, status, result.Message)
			} else {
				fmt.Printf("[-] Mining server error from %s (HTTP %d)\n", safeDaemon, status)
			}
			if len(parsedDaemons) > 1 {
				currentDaemonIdx = (currentDaemonIdx + 1) % len(parsedDaemons)
				fmt.Printf("[ Auto-Failover] Redirecting mining to healthy node: %s\n", rpcauth.SanitizeURL(parsedDaemons[currentDaemonIdx]))
				select {
				case <-loopCtx.Done():
					fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
					return
				case <-time.After(remoteFailoverWait):
				}
				continue
			}
		} else {
			if result.Message != "" {
				fmt.Printf("[-] Mining notice from %s (HTTP %d): %s\n", safeDaemon, status, result.Message)
			} else {
				fmt.Printf("[-] Mining request rejected by %s (HTTP %d)\n", safeDaemon, status)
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

// benchHashSink prevents the compiler from eliding benchmarkArmaxHashV2Worker's inner hash loop.
var benchHashSink atomic.Uint32

// benchmarkArmaxHashV2Worker measures ArmaxHash v2 throughput for a single worker using V2JobHasher.
func benchmarkArmaxHashV2Worker(netID string, prefixBytes, suffixBytes []byte, startNonce int64, duration time.Duration) (int64, error) {
	hasher, err := armaxhash.NewV2JobHasher(netID, prefixBytes, suffixBytes)
	if err != nil {
		return 0, err
	}

	nonce := startNonce
	stop := time.Now().Add(duration)
	var localCount int64
	var sink uint8
	for time.Now().Before(stop) {
		for batch := 0; batch < 256; batch++ {
			digest := hasher.HashNonce(nonce)
			sink ^= digest[0]
			nonce++
		}
		localCount += 256
	}
	benchHashSink.Add(uint32(sink))
	return localCount, nil
}

// runMinerBenchmark measures production ArmaxHash v2 CPU mining throughput per thread and total
// using the canonical serialized block header workload.
func runMinerBenchmark(numThreads int) {
	runMinerBenchmarkWith(numThreads, 2*time.Second)
}

func runMinerBenchmarkWith(numThreads int, duration time.Duration) {
	if numThreads < 1 {
		numThreads = 1
	}
	netID := core.NetworkID()
	fmt.Printf("[*] Benchmarking Armaxcoin CPU mining (armaxhash-v2, %s) across %d thread(s)...\n", netID, numThreads)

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
	for i := 0; i < numThreads; i++ {
		wg.Add(1)
		go func(threadID int) {
			defer wg.Done()
			b := dummyBlock
			startNonce := int64(threadID+1) * 1000000000
			prefixBytes := buildHeaderPrefixBytes(&b)
			suffixBytes := buildHeaderSuffixBytes(&b)

			localCount, err := benchmarkArmaxHashV2Worker(netID, prefixBytes, suffixBytes, startNonce, duration)
			if err != nil {
				fmt.Fprintf(os.Stderr, "    Thread #%d benchmark failed: %v\n", threadID, err)
				return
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
	fmt.Printf("[+] Average Hashrate per Thread: %.2f hash/s\n", totalHPS/float64(numThreads))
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

	networkTarget [32]byte // Target as a number: a hash up to it is a block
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
		if trimmed == "" {
			continue
		}
		defaultPort := "3333"
		if tlsPrefix != "" {
			defaultPort = "3334"
		}
		pools = append(pools, tlsPrefix+normalizePoolHostPort(trimmed, defaultPort))
	}
	return pools
}

// normalizePoolHostPort adds the default port to an address without one and replaces localhost by
// 127.0.0.1, because Windows may resolve it to an IPv6 address on which nothing listens. An IPv6
// address may be written with or without brackets.
func normalizePoolHostPort(address, defaultPort string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		host, port = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]"), defaultPort
	}
	if port == "" {
		port = defaultPort
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// normalizeDaemonURL adds a missing scheme to a daemon URL and replaces localhost by 127.0.0.1 for
// the same reason as normalizePoolHostPort. It returns "" for a blank value.
func normalizeDaemonURL(raw string) string {
	rest := strings.TrimRight(strings.TrimSpace(raw), "/")
	if rest == "" {
		return ""
	}
	scheme := "http://"
	for _, s := range []string{"http://", "https://"} {
		if len(rest) >= len(s) && strings.EqualFold(rest[:len(s)], s) {
			scheme, rest = s, rest[len(s):]
			break
		}
	}
	const localhost = "localhost:"
	if len(rest) >= len(localhost) && strings.EqualFold(rest[:len(localhost)], localhost) {
		rest = "127.0.0.1:" + rest[len(localhost):]
	}
	return scheme + rest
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
// or plain TCP (host:port). The timeout includes the TLS handshake.
func dialStratumEndpoint(ctx context.Context, poolEndpoint string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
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
		dialer := &tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12}}
		return dialer.DialContext(ctx, "tcp", trimmed)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", trimmed)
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

// maxStratumJobIDLength is far above what pools use. The ID is sent back with every share.
const maxStratumJobIDLength = 128

// isStratumJobID reports whether id can be printed and sent back as it is.
func isStratumJobID(id string) bool {
	if id == "" || len(id) > maxStratumJobIDLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] <= ' ' || id[i] > '~' {
			return false
		}
	}
	return true
}

// parseStratumNotify decodes the params array of a pool work notification message into a StratumJob.
//
// The hashes, the pool address, and the target become fields of the block header, which are
// separated by colons and not escaped. A value that contained a colon would shift the fields after
// it, and the miner would hash something other than the block that it shows and reports.
func parseStratumNotify(params []interface{}) (*StratumJob, error) {
	if len(params) < 8 {
		return nil, fmt.Errorf("work notification requires at least 8 params, got %d", len(params))
	}
	jobID, _ := params[0].(string)
	prevHash, _ := params[1].(string)
	merkleRoot, _ := params[2].(string)
	poolAddr, _ := params[3].(string)
	targetHex, _ := params[4].(string)
	ntimeStr, _ := params[5].(string)

	if !isStratumJobID(jobID) {
		return nil, fmt.Errorf("work notification has an unusable job ID %.40q", jobID)
	}
	if !core.IsCanonicalTargetHex(prevHash) || !core.IsCanonicalTargetHex(merkleRoot) {
		return nil, fmt.Errorf("work notification hashes are not 64 lowercase hex characters: %.80q, %.80q", prevHash, merkleRoot)
	}
	if !core.ValidateAddress(poolAddr) {
		return nil, fmt.Errorf("work notification has a pool address that is not valid on %s: %.100q", core.NetworkID(), poolAddr)
	}

	if !core.IsCanonicalTargetHex(targetHex) {
		return nil, fmt.Errorf("work notification target is not 64 lowercase hex characters: %.80q", targetHex)
	}
	targetInt, ok := new(big.Int).SetString(targetHex, 16)
	if !ok || targetInt.Sign() <= 0 {
		return nil, fmt.Errorf("work notification has out-of-range target %.80q", targetHex)
	}
	networkTarget, err := armaxhash.BigIntToTarget(targetInt)
	if err != nil {
		return nil, fmt.Errorf("work notification has out-of-range target %.80q: %w", targetHex, err)
	}

	// The target belongs to exactly this second (see newCandidateBlock), so there is no substitute
	// for a missing time.
	timestamp, ok := parseStratumNTime(ntimeStr)
	if !ok {
		return nil, fmt.Errorf("work notification has an unusable ntime %.40q", ntimeStr)
	}

	cleanJobs := true
	if c, ok := params[6].(bool); ok {
		cleanJobs = c
	}

	var height int
	switch v := params[7].(type) {
	case float64:
		if v >= 1 && v <= math.MaxInt32 && v == math.Trunc(v) {
			height = int(v)
		}
	case string:
		if n, err := strconv.ParseInt(v, 10, 32); err == nil {
			height = int(n)
		}
	}
	if height < 1 {
		return nil, fmt.Errorf("work notification has no usable block height: %.40q", fmt.Sprint(params[7]))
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

		networkTarget: networkTarget,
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
	stratumNonceEn1Shift    = 32
	stratumNonceEn1Bits     = 20
	stratumNonceEn1Mask     = uint64(1)<<stratumNonceEn1Bits - 1
	stratumNonceLocalMask   = int64(1)<<stratumNonceEn1Shift - 1
	maxSafeStratumNonceMask = int64(1)<<52 - 1
)

// stratumWorkerStartNonce returns the starting nonce for workerID in jobSeq inside partitionBase,
// keeping the nonce within its extraNonce1 partition (bits 32..51) and below 2^52.
func stratumWorkerStartNonce(partitionBase, jobSeq int64, workerID int) int64 {
	partition := partitionBase &^ stratumNonceLocalMask & maxSafeStratumNonceMask
	local := ((jobSeq&0xfff)<<20 + int64(workerID)) & stratumNonceLocalMask
	return partition | local
}

// nextStratumNonce advances a Stratum nonce by step while wrapping bits 0..31 inside the
// worker's extraNonce1 partition (bits 32..51) so it never crosses 2^52 - 1.
func nextStratumNonce(nonce, step int64) int64 {
	partition := nonce &^ stratumNonceLocalMask & maxSafeStratumNonceMask
	local := (nonce + step) & stratumNonceLocalMask
	return partition | local
}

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
