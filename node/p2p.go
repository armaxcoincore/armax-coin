package node

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"

	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

const (
	MaxPeersDefault               = 50
	MaxInboundPeersDefault        = 38                // Default reserved inbound connection cap within MaxPeersDefault
	MaxOutboundPeersDefault       = 12                // Default reserved outbound connection cap within MaxPeersDefault
	MaxInboundFingerprints        = 2048              // RAM-only FIFO cache cap for inbound TLS client cert fingerprints
	MaxAddressBookSize            = 1000              // Maximum addresses stored in address book [N-16]
	MaxPeersPerResponse           = 250               // Maximum peers returned in PEERS_LIST [N-16]
	MaxPeerFailures               = 3                 // Number of consecutive failures before evicting dead peer [N-16]
	MaxSyncConcurrency            = 8                 // Max parallel workers for SyncBestPeer [N-16]
	MaxPeersPerSubnet             = 3                 // Maximum concurrent peers/connections allowed per /24 subnet (Sybil/Eclipse defense)
	MaxIncomingPacketSize         = 8 * 1024 * 1024   // 8 MiB max per P2P JSON line frame (accommodates 2 MB TxBinaryV1 JSON blocks) [P2-4]
	LargePayloadThresholdBytes    = 1 * 1024 * 1024   // Frames > 1 MiB acquire a lease from the aggregate budget
	MaxAggregateLargePayloadBytes = 32 * 1024 * 1024  // 32 MiB process-wide transient large-payload ceiling (caps concurrent frame memory across peers)
	LargePayloadAcquireTimeout    = 2 * time.Second   // Bounded backpressure wait (~2s) before dropping saturated large frames
	maxConcurrentPushDecompress   = 2                 // Concurrent PUSH_BLOCKS deflate inflation cap (bounds inflate memory amplification)
	MaxBlockRangeResponseBytes    = core.MaxBlockSize // >= MaxBlockSize (2,000,000 B), ensures always returning at least 1 block [P2-4]
	MaxSyncBatchBytes             = 8 * 1024 * 1024   // 8 MiB canonical blk.Size() cap per ResolveFork commit batch (~16-20 MiB peak heap)
	SocketTimeoutDuration         = 20 * time.Second
	PeersFile                     = "peers.json"
	SyncChunkSize                 = 250              // Maximum blocks per GET_BLOCK_RANGE request
	MaxOrphanBlocks               = 100              // Maximum orphan blocks in buffer [N-17]
	MaxOrphanBlocksPerPeer        = 10               // Maximum orphan blocks allowed per peer [N-17]
	MaxOrphanTxs                  = 500              // Maximum pending out-of-order transactions [N-17]
	MaxOrphanTxsPerPeer           = 25               // Maximum queued/in-flight orphan transactions per peer IP (prevents single-peer orphan flooding)
	OrphanTxExpiry                = 10 * time.Minute // Out-of-order tx expiration window [N-17]
	OrphanBlockExpiry             = 10 * time.Minute // Orphan block expiration window; an expired slot frees the sender's quota
	DefaultBanDuration            = 12 * time.Hour   // Misbehavior ban duration (reduced from 24h to 12h) [v1.0.10]
	MaxPeerInactivityDuration     = 2 * time.Hour    // Unresponsive non-seed peer eviction threshold [v1.0.10]
	maxRebroadcastTxsPerCycle     = 100              // Cap mempool txs rebroadcast per sync cycle
)

const (
	// MaxOrphanTxNonceGap bounds how far ahead of the sender's next nonce an orphan transaction may
	// be. No mempool holds more than MaxTxsPerSender pending transactions of one sender, so a relayed
	// nonce is further ahead than that only while this node trails the relayer by a block or two.
	MaxOrphanTxNonceGap = 2 * core.MaxTxsPerSender
	// orphanTxScanDebounce is the minimum spacing of top-level orphan transaction scans [T5].
	orphanTxScanDebounce = 100 * time.Millisecond
)

// extractSubnet derives the /24 IPv4 or /48 IPv6 subnet prefix for Sybil/Eclipse attack mitigation
func extractSubnet(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if ip.IsLoopback() {
		return "127.0.0.1"
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4.Mask(net.CIDRMask(24, 32)).String() // /24 subnet (e.g. 192.168.1.0)
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() // /48 IPv6 prefix
}

// extractHost extracts only the IP / host part without port
func extractHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// parseNetworkID parses and validates a network identifier or alias against exact supported profiles [P1-A]
func parseNetworkID(idOrName string) (canonicalNetID string, subDir string, err error) {
	switch strings.ToUpper(strings.TrimSpace(idOrName)) {
	case "ARMX-MAINNET-1", "MAINNET":
		return "ARMX-MAINNET-1", "mainnet", nil
	case "ARMX-TESTNET-1", "TESTNET":
		return "ARMX-TESTNET-1", "testnet", nil
	case "ARMX-REGTEST-1", "REGTEST":
		return "ARMX-REGTEST-1", "regtest", nil
	case "ARMX-SOAK-1", "SOAK", "TEST":
		return "ARMX-SOAK-1", "soak", nil
	default:
		return "", "", fmt.Errorf("unsupported or unknown network ID: %q (supported: mainnet, testnet, regtest, soak)", idOrName)
	}
}

// networkSubDir returns the subdirectory name for a given network ID, or error if invalid [P1-A]
func networkSubDir(netID string) (string, error) {
	_, subDir, err := parseNetworkID(netID)
	return subDir, err
}

// isPrivatePeersAllowedForNetwork determines if private/loopback peers are allowed based solely on network identity and explicit environment variable [N-05, N-16, P1-A]
func isPrivatePeersAllowedForNetwork(idOrName string) bool {
	canon, _, err := parseNetworkID(idOrName)
	if err != nil {
		return false
	}
	if canon == "ARMX-MAINNET-1" && core.IsLocalMainnet() {
		return true // Allow loopback peers strictly for local mainnet instance
	}
	if os.Getenv("ARMX_ALLOW_PRIVATE_PEERS") == "1" {
		return true
	}
	switch canon {
	case "ARMX-TESTNET-1", "ARMX-REGTEST-1", "ARMX-SOAK-1":
		return true
	default:
		return false
	}
}

// derivePeerStorePath computes an isolated, immutable peer store filesystem path for a given base data directory and network ID [P1-A]
func derivePeerStorePath(baseDataDir string, networkID string) (string, error) {
	canonicalNetID, subDir, err := parseNetworkID(networkID)
	if err != nil {
		return "", err
	}

	baseDir := baseDataDir
	if baseDir == "" {
		baseDir = os.Getenv("ARMX_DATA_DIR")
	}

	var targetDir string
	if baseDir != "" {
		cleanBase := filepath.Clean(baseDir)
		if subDir != "" {
			if strings.EqualFold(filepath.Base(cleanBase), subDir) {
				targetDir = cleanBase
			} else {
				targetDir = filepath.Join(cleanBase, subDir)
			}
		} else {
			targetDir = cleanBase
		}
	} else {
		// No data dir specified: check executable dir or local dir
		if execPath, err := os.Executable(); err == nil {
			execDir := filepath.Dir(execPath)
			if subDir != "" {
				execDir = filepath.Join(execDir, subDir)
			}
			candidate := filepath.Join(execDir, PeersFile)
			if _, err := os.Stat(candidate); err == nil {
				return candidate, nil
			}
		}
		if subDir != "" {
			targetDir = subDir
		} else {
			targetDir = "."
		}
	}

	if err := os.MkdirAll(targetDir, 0700); err != nil {
		return "", fmt.Errorf("failed to create peer store directory %s: %w", targetDir, err)
	}

	targetPath := filepath.Join(targetDir, PeersFile)

	// Perform backward-compatible migration for legacy peer stores if needed
	if err := migrateLegacyPeerStore(targetPath, canonicalNetID, subDir); err != nil {
		return "", err
	}

	return targetPath, nil
}

var (
	migrateLegacyWriteFileHook func(filename string, data []byte, perm os.FileMode) error
)

// migrateLegacyPeerStore handles backward compatibility for existing mainnet and testnet peer stores [P1-A]
// It inspects legacy files non-destructively and leaves them intact.
func migrateLegacyPeerStore(targetPath string, canonicalNetID string, subDir string) error {
	if fi, err := os.Stat(targetPath); err == nil {
		if fi.IsDir() {
			return fmt.Errorf("peer store path %s is a directory, not a regular file", targetPath)
		}
		return nil // Target file already exists, no migration needed
	}

	writeFn := os.WriteFile
	if migrateLegacyWriteFileHook != nil {
		writeFn = migrateLegacyWriteFileHook
	}

	targetDir := filepath.Dir(targetPath)
	parentDir := filepath.Dir(targetDir)

	// Check if legacy peer store exists in parent directory (e.g. <parent>/peers.json)
	legacyPath := filepath.Join(parentDir, PeersFile)
	if data, err := os.ReadFile(legacyPath); err == nil {
		var store VersionedPeerStore
		if err := json.Unmarshal(data, &store); err != nil {
			return fmt.Errorf("corrupt legacy peer store found at %s: %w", legacyPath, err)
		}
		if store.Version != 1 {
			return fmt.Errorf("unsupported legacy peer store version %d in %s", store.Version, legacyPath)
		}
		if store.NetworkID == canonicalNetID {
			if err := writeFn(targetPath, data, 0600); err != nil {
				return fmt.Errorf("failed to write migrated peer store to %s: %w", targetPath, err)
			}
			fmt.Printf("[!] Notice: Found legacy peer store at %s for network %s. Copied to isolated path %s. The legacy file was left intact.\n", legacyPath, canonicalNetID, targetPath)
			return nil
		}
		// If parent store belongs to another network, it's not a legacy store for this sub-network
		if store.NetworkID != "ARMX-MAINNET-1" && store.NetworkID != "" {
			return fmt.Errorf("legacy peer store network ID mismatch at %s: store has %q, expected %q", legacyPath, store.NetworkID, canonicalNetID)
		}
	}
	return nil
}

func getPeersPath() string {
	path, _ := derivePeerStorePath("", core.NetworkID())
	return path
}

// PeerInfo holds address book metadata for a peer node [N-16]
type PeerInfo struct {
	Address         string    `json:"address"`
	SeedHost        string    `json:"seed_host,omitempty"` // Originating configured DNS seed host:port when unambiguously resolved
	LastSeen        time.Time `json:"last_seen"`
	Failures        int       `json:"failures"`
	Height          int       `json:"height"`
	NetworkID       string    `json:"network_id"`
	CertFingerprint string    `json:"cert_fingerprint,omitempty"` // [F1] SHA-256 certificate pubkey fingerprint for TOFU pinning
}

// PeerEntry represents the deduplicated public representation of a peer [v1.0.6]
type PeerEntry struct {
	CanonicalID     string `json:"canonical_id"`
	DisplayAddress  string `json:"display_address"`
	Endpoint        string `json:"endpoint"`
	CertFingerprint string `json:"cert_fingerprint,omitempty"`
	AuthMode        string `json:"auth_mode,omitempty"`
	IsSeed          bool   `json:"is_seed"`
	IsActive        bool   `json:"is_active"`
}

func peerAuthMode(certFingerprint string) string {
	if certFingerprint != "" {
		return "tofu_verified"
	}
	return "unauthenticated"
}

// ServerLifecycleState defines the operational lifecycle states of PeerServer.
type ServerLifecycleState int

const (
	// ServerStateStopped indicates the server is offline; configuration setters are allowed.
	ServerStateStopped ServerLifecycleState = iota
	// ServerStateStarting indicates the server is binding its listener and initializing.
	ServerStateStarting
	// ServerStateRunning indicates the server listener and loops are actively running.
	ServerStateRunning
	// ServerStateStopping indicates the server is actively tearing down resources.
	ServerStateStopping
)

func (s ServerLifecycleState) String() string {
	switch s {
	case ServerStateStopped:
		return "stopped"
	case ServerStateStarting:
		return "starting"
	case ServerStateRunning:
		return "running"
	case ServerStateStopping:
		return "stopping"
	default:
		return "unknown"
	}
}

// serverCycle tracks the ownership, cancellation, workers, and active sockets for one server lifecycle generation [P1-A Hardening].
type serverCycle struct {
	id          uint64
	quitChan    chan struct{}
	doneChan    chan struct{}
	wg          sync.WaitGroup
	connsMu     sync.Mutex
	activeConns map[net.Conn]struct{}
	cancelOnce  sync.Once
	doneOnce    sync.Once
}

type PeerServer struct {
	Port                    string
	Bind                    string
	netIDVal                atomic.Pointer[string] // Single synchronized source of truth for runtime queries [C-33]
	DataDir                 string                 // Custom instance data directory for isolated peer storage [P1-A]
	peerStorePath           string                 // [P1-A] Resolved immutable peer store path
	peerStoreInitErr        error                  // [P1-A] Peer store directory creation / path error
	Peers                   []string
	dialablePeers           []string             // Canonical normalized ip:port dial targets synchronized with Peers
	newPeers                map[string]*PeerInfo // [N-16] Untried peer candidates
	triedPeers              map[string]*PeerInfo // [N-16] Handshake verified peers
	Lock                    sync.RWMutex
	Blockchain              *core.Blockchain
	MaxPeers                int
	MaxInboundPeers         int
	MaxOutboundPeers        int
	ActiveConns             int32
	activeInbound           int32
	activeOutbound          int32
	connLock                sync.Mutex
	subnetConns             map[string]int
	DHT                     *RoutingTable // Kademlia DHT routing table for decentralized peer discovery
	seenLock                sync.Mutex
	seenTxs                 map[string]time.Time // keyed by WitnessHashHex, so a re-encoded copy cannot shadow the original
	seenBlks                map[string]time.Time
	negativeBlks            map[string]time.Time     // [T2] Bounded negative cache of invalid block digests
	inFlightBlks            map[string]chan struct{} // header hashes being processed; the channel closes when that finishes
	syncCooldowns           map[string]time.Time     // [T3] Peer IP -> last sync trigger time
	relayLock               sync.Mutex
	relayedTxs              map[string]map[string]time.Time
	txSendSchedule          map[string]time.Time // peer -> end of the send slots reserved so far (relayLock), see reserveTxSend
	syncMu                  sync.Mutex
	syncingHosts            map[string]bool // host -> whether the running sync holds the sync gate
	rebroadcastMu           sync.Mutex
	rebroadcastOffset       int // mempool position where the next rebroadcast round starts
	seedMu                  sync.RWMutex
	seedPeers               []string            // configured seeds (host:port or DNS name), re-dialed after isolation
	seedAddrs               map[string]struct{} // resolved seed addresses, never evicted from the peer store
	seedHostToIPs           map[string][]string // DNS seed endpoint -> resolved IP endpoints mapping [v1.0.6 dashboard fix]
	seedIPToHosts           map[string][]string // resolved IP endpoint -> DNS seed endpoints mapping [v1.0.6 dashboard fix]
	resolveSeed             seedResolver        // nil means resolveDNSSeed
	seedRefreshGen          uint64
	inboundSessionsMu       sync.RWMutex
	activeInboundConns      map[net.Conn]string // active inbound connections -> remote address [v1.0.6 dashboard fix]
	inboundIdentityMu       sync.Mutex
	inboundFingerprints     map[string]struct{}  // RAM-only bounded cache for inbound TLS client identities
	inboundFingerprintOrder []string             // FIFO eviction order for inboundFingerprints
	expectedChains          map[string]time.Time // [N-04] tracks requested chains to reject unsolicited CHAIN_RESPONSE
	orphanLock              sync.Mutex
	orphanBlocks            map[string]*orphanBlockEntry // [N-06, N-17] orphan block buffer keyed by Block.Hash
	orphanTxs               map[string]*orphanTxEntry    // [N-17] out-of-order pending transactions pool
	orphanTxInFlight        map[string]int               // Per-peer IP pre-verify orphan tx reservations (bounds concurrent signature verification bursts)
	lastOrphanScan          time.Time                    // [T5] Timestamp of last top-level orphan tx scan
	orphanScanPending       bool                         // a debounced orphan tx scan is already scheduled
	DisableSubnetLimit      bool                         // [N-12] Allow multiple connections from same subnet (LAN/testnet)
	AllowPrivatePeers       bool                         // [N-05, N-16] Allow loopback and private IP addresses (LAN/testnet)
	RequireTLS              bool                         // [N-08] Require strict TLS 1.3
	P2PTOFU                 bool                         // [F1] Enable Trust-On-First-Use (TOFU) TLS certificate fingerprint pinning
	tlsConfig               *tls.Config                  // Instance TLS config for concurrent safety
	peerStoreCorrupted      bool                         // [Phase 5, Follow-up Point 4] Fail-closed flag when peer store file is corrupt
	savePeersLock           sync.Mutex                   // [P1 Final Blocker] Serializes peer-store snapshot -> marshal -> write -> sync -> rename transactions
	lastPeerStoreSave       time.Time                    // protected by savePeersLock; throttles metadata-only RecordPeerSuccess writes
	peerStoreDirty          bool                         // protected by savePeersLock; true when metadata-only updates await flush
	tofuLock                sync.Mutex                   // [P1 Final Fix] Serializes first-contact TOFU pinning per peer address
	pendingTOFU             map[string]*pendingPin       // [P1 Final Fix] In-flight first-contact persistence attempts per peer
	failedPins              map[string]string            // [P1 Final Fix] peerAddr -> cert fingerprint that failed persistence; prevents silent repinning
	tofuPins                map[string]string            // protected by Lock; normalized endpoint -> lowercase SPKI fingerprint, survives liveness eviction
	banLock                 sync.RWMutex                 // [N-15] Ban and rate limit mutex
	banScores               map[string]banScoreEntry     // [N-15] Misbehavior ban scores per IP
	bannedIPs               map[string]time.Time         // [N-15] Active IP bans and expiry (<= maxBannedIPs)
	skewStrikes             map[string][]time.Time       // [F-04] Timestamp strikes for minor clock skew
	banFileMu               sync.Mutex                   // serializes writes of bans.json
	banPersistWg            sync.WaitGroup               // tracks async persistBans writes for clean shutdown
	whitelistLock           sync.RWMutex                 // [P2P Whitelist] guards whitelistIPs and staticWhitelistIPs
	whitelistIPs            map[string]struct{}          // [P2P Whitelist] Operator-whitelisted IP addresses (exempt from bans/rate-limits)
	staticWhitelistIPs      map[string]struct{}          // [P2P Whitelist] Config/API whitelisted IPs preserved across whitelist.json reloads
	whitelistModTime        time.Time                    // [P2P Whitelist] last modified time of whitelist.json
	pushMu                  sync.Mutex                   // serializes PUSH_BLOCKS application
	pushSessionsMu          sync.Mutex
	pushSessions            map[string]*pushBufferSession
	pushCooldownMu          sync.Mutex
	pushCooldowns           map[string]time.Time           // peer address -> last chain push
	activeChainPushes       atomic.Int32                   // running pushChainToPeer sessions (<= MaxConcurrentChainPushes)
	mempoolSyncRunning      atomic.Bool                    // one SyncMempool/RebroadcastMempool round at a time
	newPeerProbesRunning    atomic.Bool                    // one probeNewPeers round at a time
	inboundProbeBudgets     map[string]probeBudget         // probes of self-announced endpoints per source (reachabilityMu)
	peerStoreWrites         atomic.Int64                   // completed peers.json writes (fsync + rename)
	seedPinMu               sync.RWMutex                   // guards seedPins, seedHostPins, seedHostResolvedIPs, seedIPPins
	seedPins                map[string]string              // normalized endpoint -> pinned SPKI fp (backwards-compatible lookup)
	seedHostPins            map[string]string              // normalized configured seed host:port -> pinned SPKI fp
	seedHostResolvedIPs     map[string][]string            // normalized seed host:port -> last resolved ip:port endpoints
	seedIPPins              map[string]map[string]struct{} // normalized resolved ip:port -> set of distinct pinned SPKI fps
	rateTrackers            map[string]*peerRateTracker    // [N-15] Token bucket and endpoint trackers
	handshakeTrackers       map[string]tokenBucket         // inbound connection attempts per subnet (banLock)
	BlockRangeBurst         float64                        // Configurable burst for GET_BLOCK_RANGE (token-bucket limiter; default 120.0)
	BlockRangeRefillRate    float64                        // Configurable refill rate/sec for GET_BLOCK_RANGE (default 20.0)
	listener                net.Listener                   // [T-06] Active TCP listener
	quitChan                chan struct{}                  // [T-06] Shutdown signal channel
	stopLock                sync.Mutex
	outboundMu              sync.Mutex
	outboundSessions        map[string]*outboundPeerSession
	inflightDials           map[string]*inflightPeerDial
	reachabilityMu          sync.Mutex
	unreachablePeers        map[string]time.Time
	probingPeers            map[string]bool
	announcedPeers          map[string]time.Time

	// lifecycleLock protects against store path/network transitions racing with active TOFU operations [P1-A Lifecycle Race Fix].
	//
	// Documented Lock Hierarchy (must strictly be acquired in this order to prevent deadlocks):
	//   Level 1: lifecycleLock (sync.RWMutex) - top-level lifecycle / store migration lock (read for TOFU, DialPeer, AddPeer, RecordPeerFailure, RecordPeerSuccess operations; write for SetDataDir/SetNetworkID/state transitions)
	//   Level 2: savePeersLock (sync.Mutex)   - serializes disk persistence transactions
	//   Level 3: tofuLock      (sync.Mutex)   - serializes in-memory pending TOFU registration
	//   Level 4: Lock          (sync.RWMutex) - protects in-memory peer maps and fields
	//   Level 5: stopLock      (sync.Mutex)   - listener shutdown synchronization
	syncStateMu sync.RWMutex
	// peerTipClaims holds the latest unverified HEIGHT_RESPONSE claim per peer host. Claims expire
	// and are discarded when the peer fails to deliver blocks, so a single peer cannot pin the
	// sync gate closed indefinitely.
	peerTipClaims map[string]peerTipClaim
	// syncFailures holds hosts that recently claimed to be ahead but delivered no block. Their
	// claims do not hold the sync gate, and syncs with them pause for a growing time.
	syncFailures       map[string]syncFailure
	initialSyncDone    bool
	lastSyncSuccess    time.Time
	hasConfiguredSeeds bool

	lifecycleLock sync.RWMutex
	state         ServerLifecycleState
	serverStarted bool          // Preserved for backwards compatibility, mirrors state == ServerStateRunning
	serverDone    chan struct{} // Closed when StartServer accept loop and teardown fully exit
	currentCycle  uint64
	activeCycle   *serverCycle

	largePayloadMu     sync.Mutex
	largePayloadUsed   int64
	largePayloadNotify chan struct{}
	pushDecompressMu   sync.Mutex
	pushDecompressSem  chan struct{}
	rangeCompressSem   chan struct{} // slots of compressRange (created under pushDecompressMu)
}

// SyncStatus describes whether the P2P node is caught up enough to safely mine public blocks.
type SyncStatus struct {
	Syncing         bool    `json:"syncing"`
	Synced          bool    `json:"synced"`
	InitialSyncDone bool    `json:"initial_sync_done"`
	LocalHeight     int     `json:"local_height"`
	BestPeerHeight  int     `json:"best_peer_height"`
	SyncProgress    float64 `json:"sync_progress"`
	PeersActive     int     `json:"peers_active"`
	Reason          string  `json:"sync_reason,omitempty"`
}

type pendingPin struct {
	fp   string
	done chan struct{}
	err  error
}

type orphanBlockEntry struct {
	Block   core.Block
	PeerIP  string
	AddedAt time.Time
}

type orphanTxEntry struct {
	Tx      core.Transaction
	PeerIP  string
	AddedAt time.Time
}

type peerRateTracker struct {
	tokens               float64
	lastRefill           time.Time
	blockTokens          float64
	lastBlockRefill      time.Time
	blockRangeTokens     float64
	lastBlockRangeRefill time.Time
	forkpointTokens      float64
	lastForkpointRefill  time.Time
	mempoolTokens        float64
	lastMempoolRefill    time.Time
	newTx                tokenBucket // NEW_TX messages that are processed
	newTxExcess          tokenBucket // NEW_TX messages above that limit that are dropped without ban score
}

func (tr *peerRateTracker) lastActive() time.Time {
	if tr == nil {
		return time.Time{}
	}
	latest := tr.lastRefill
	for _, ts := range []time.Time{
		tr.lastBlockRefill,
		tr.lastBlockRangeRefill,
		tr.lastForkpointRefill,
		tr.lastMempoolRefill,
		tr.newTx.last,
	} {
		if ts.After(latest) {
			latest = ts
		}
	}
	return latest
}

const (
	MaxSessionRespBytes      = 16 * 1024 * 1024
	AuthenticatedIdleTimeout = 90 * time.Second
	// InboundHandshakeTimeout bounds how long a new inbound connection may take (including the TLS
	// handshake) to deliver its first message before it is dropped, freeing the slot for honest peers.
	InboundHandshakeTimeout    = 5 * time.Second
	UnreachablePeerCooldown    = 2 * time.Hour // Inbound NAT/firewall unreachable port cooldown [v1.0.10]
	EvictedPeerCooldown        = 2 * time.Hour // Dead/evicted peer dial cooldown (do not retry for >= 2h) [v1.0.10]
	SelfAnnounceInterval       = 10 * time.Minute
	InboundProbeTimeout        = 3 * time.Second
	maxConcurrentInboundProbes = 4
	maxInboundPeersPerMessage  = 64
	maxNewPeersPerMessage      = 16

	// Periodic runtime map GC intervals, stale-entry TTLs, and hard size ceilings
	runtimeMapGCInterval       = 3 * time.Minute
	peerSuccessPersistInterval = 5 * time.Minute
	maxRateTrackers            = 4096
	maxBanScores               = 8192
	maxSkewStrikes             = 4096
	maxTOFUPins                = 4096
	maxSeenTxs                 = 10000
	maxSeenBlks                = 5000
	maxRelayedTxs              = 10000
	rateTrackerIdleTTL         = 15 * time.Minute
	banScoreIdleTTL            = 1 * time.Hour
	skewStrikeWindow           = 10 * time.Minute
	seenTxTTL                  = 10 * time.Minute
	seenBlkTTL                 = 30 * time.Minute
	syncCooldownTTL            = 30 * time.Second
)

var (
	errSessionClosed               = errors.New("P2P outbound session was closed before write")
	errLargePayloadBudgetExhausted = errors.New("aggregate large P2P payload budget exhausted")
	errOutboundLimitExceeded       = errors.New("outbound connection limit exceeded")
)

func isP2PDebugEnabled() bool {
	return os.Getenv("ARMX_P2P_DEBUG") == "1" || core.IsDebugEnabled(core.LogCategoryNet)
}

func debugLogf(format string, args ...any) {
	if isP2PDebugEnabled() {
		core.LogDebug(core.LogCategoryNet, format, args...)
	}
}

func isBenignDisconnectErr(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "closed network connection") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "eof")
}

// classifyInboundDisconnectReason categorizes an inbound read error into a concise observability label.
func classifyInboundDisconnectReason(err error, readTimeout time.Duration, framesProcessed int) string {
	if err == nil {
		return "normal_close"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "remote_eof"
	}
	if errors.Is(err, net.ErrClosed) {
		return "local_closed"
	}
	if isTimeoutError(err) {
		if readTimeout == InboundHandshakeTimeout && framesProcessed == 0 {
			return "handshake_timeout"
		}
		if readTimeout == AuthenticatedIdleTimeout {
			return "idle_timeout"
		}
		return "read_timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "eof"):
		return "remote_eof"
	case strings.Contains(msg, "connection reset") || strings.Contains(msg, "forcibly closed") || strings.Contains(msg, "broken pipe"):
		return "peer_reset"
	case strings.Contains(msg, "closed network connection"):
		return "local_closed"
	case strings.Contains(msg, "exceeds hard limit"):
		return "frame_too_large"
	case errors.Is(err, errLargePayloadBudgetExhausted):
		return "payload_budget_exhausted"
	default:
		return "read_error"
	}
}

type inflightPeerDial struct {
	done    chan struct{}
	session *outboundPeerSession
	err     error
}

type outboundPeerSession struct {
	peerAddress string
	conn        net.Conn
	reader      *bufio.Reader
	cycle       *serverCycle
	release     func()

	// Serializes request-response exchanges on this connection.
	mu                 sync.Mutex
	closed             atomic.Bool
	handshakeValidated atomic.Bool // Valid GET_HEIGHT exchange; not proof of identity when TOFU is disabled.
	lastUsed           atomic.Int64
	lastAppTraffic     atomic.Int64 // Timestamp of last non-heartbeat application RPC/message
	closeOnce          sync.Once
}

func (s *outboundPeerSession) close() {
	if s == nil {
		return
	}

	s.closed.Store(true)
	s.closeOnce.Do(func() {
		if s.conn != nil {
			_ = s.conn.Close()
		}
		if s.cycle != nil {
			s.cycle.connsMu.Lock()
			if s.cycle.activeConns != nil {
				delete(s.cycle.activeConns, s.conn)
			}
			s.cycle.connsMu.Unlock()
		}
		if s.release != nil {
			s.release()
		}
	})
}

func (s *outboundPeerSession) isClosed() bool {
	if s == nil {
		return true
	}
	return s.closed.Load()
}

func (s *outboundPeerSession) touch() {
	if s != nil {
		s.lastUsed.Store(time.Now().UnixNano())
	}
}

func (s *outboundPeerSession) touchApp() {
	if s != nil {
		s.lastAppTraffic.Store(time.Now().UnixNano())
	}
}

func (s *outboundPeerSession) lastAppActivity() int64 {
	if s == nil {
		return 0
	}
	return s.lastAppTraffic.Load()
}

func (s *outboundPeerSession) lastActivity() time.Time {
	if s == nil {
		return time.Time{}
	}
	ns := s.lastUsed.Load()
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (p *PeerServer) isShuttingDown() bool {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()
	if p.state == ServerStateStopping {
		return true
	}
	if p.activeCycle != nil {
		select {
		case <-p.activeCycle.quitChan:
			return true
		default:
		}
	}
	return false
}

const ownPublicIPsTTL = 60 * time.Second

var (
	ownPublicIPsMu sync.Mutex
	ownPublicIPs   []net.IP
	ownPublicIPsAt time.Time
)

func cachedOwnPublicIPs() []net.IP {
	ownPublicIPsMu.Lock()
	defer ownPublicIPsMu.Unlock()
	if !ownPublicIPsAt.IsZero() && time.Since(ownPublicIPsAt) < ownPublicIPsTTL {
		return ownPublicIPs
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ownPublicIPs
	}
	var ips []net.IP
	for _, a := range addrs {
		var ifaceIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ifaceIP = v.IP
		case *net.IPAddr:
			ifaceIP = v.IP
		}
		if ifaceIP != nil && !ifaceIP.IsLoopback() && !ifaceIP.IsPrivate() && ifaceIP.IsGlobalUnicast() {
			ips = append(ips, ifaceIP)
		}
	}
	ownPublicIPs = ips
	ownPublicIPsAt = time.Now()
	return ownPublicIPs
}

func isOwnPublicInterfaceIP(host string) bool {
	ip := parseIPWithoutZone(host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || !ip.IsGlobalUnicast() {
		return false
	}
	for _, ifaceIP := range cachedOwnPublicIPs() {
		if ifaceIP.Equal(ip) {
			return true
		}
	}
	return false
}

func (p *PeerServer) isSelfPeerAddress(peerAddress string) bool {
	if peerAddress == "" || p.Port == "" {
		return false
	}
	host, portStr, err := net.SplitHostPort(peerAddress)
	if err != nil || portStr != p.Port {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" || strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil && ip.IsLoopback() {
		return true
	}
	if isOwnPublicInterfaceIP(host) {
		return true
	}
	return false
}

func isSamePeerOrHost(peerAddr, senderAddr string) bool {
	if peerAddr == "" || senderAddr == "" {
		return false
	}
	if peerAddr == senderAddr {
		return true
	}
	normPeer := normalizePeerEndpoint(peerAddr)
	normSender := normalizePeerEndpoint(senderAddr)
	if normPeer != "" && normPeer == normSender {
		return true
	}
	peerHost := extractHost(normPeer)
	senderHost := extractHost(normSender)
	if peerHost == "" || senderHost == "" {
		return false
	}
	peerIP := parseIPWithoutZone(peerHost)
	senderIP := parseIPWithoutZone(senderHost)
	sameHost := strings.EqualFold(peerHost, senderHost) || (peerIP != nil && senderIP != nil && peerIP.Equal(senderIP))
	if !sameHost {
		return false
	}
	if isLoopbackIP(peerIP) || strings.EqualFold(peerHost, "localhost") {
		_, senderPort, err := net.SplitHostPort(normSender)
		if err == nil && senderPort != "" {
			return false
		}
	}
	return true
}

func (p *PeerServer) markPeerUnreachable(addr string, ttl time.Duration) {
	if addr == "" {
		return
	}
	p.reachabilityMu.Lock()
	defer p.reachabilityMu.Unlock()
	if p.unreachablePeers == nil {
		p.unreachablePeers = make(map[string]time.Time)
	}
	now := time.Now()
	p.makeUnreachableRoomLocked(now)
	p.unreachablePeers[addr] = now.Add(ttl)
	norm := normalizePeerEndpoint(addr)
	if norm != "" && norm != addr {
		p.unreachablePeers[norm] = now.Add(ttl)
	}
}

func (p *PeerServer) clearPeerUnreachable(addr string) {
	if addr == "" {
		return
	}
	p.reachabilityMu.Lock()
	defer p.reachabilityMu.Unlock()
	if p.unreachablePeers != nil {
		delete(p.unreachablePeers, addr)
		norm := normalizePeerEndpoint(addr)
		if norm != "" {
			delete(p.unreachablePeers, norm)
		}
	}
}

func (p *PeerServer) clearAllPeerUnreachable() {
	p.reachabilityMu.Lock()
	defer p.reachabilityMu.Unlock()
	p.unreachablePeers = nil
}

// SetSeedPeers records the configured seed list so the node can re-dial it after
// losing connectivity. Seeds are protected from eviction and are re-added on demand.
func (p *PeerServer) SetSeedPeers(seeds []string) {
	p.setSeedPeers(context.Background(), seeds)
}

// setSeedPeers is SetSeedPeers with a context that stops the seed lookup and leaves the address
// book and its file untouched from then on.
func (p *PeerServer) setSeedPeers(ctx context.Context, seeds []string) {
	p.recordSeedPeers(seeds)
	p.reseedPeers(ctx, true)
}

// recordSeedPeers stores the configured seed list without looking the seeds up. A server that
// resolves them in the background calls it before StartServer, so that the sync gate knows from the
// start that seeds exist and stored seed addresses keep their protection.
func (p *PeerServer) recordSeedPeers(seeds []string) {
	uniqueSeeds := make([]string, 0, len(seeds))
	seen := make(map[string]struct{}, len(seeds))
	for _, seed := range seeds {
		seed = strings.TrimSpace(seed)
		if seed == "" {
			continue
		}
		key := normalizePeerEndpoint(seed)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		uniqueSeeds = append(uniqueSeeds, seed)
	}
	p.seedMu.Lock()
	p.seedPeers = uniqueSeeds
	p.seedRefreshGen++
	p.seedMu.Unlock()

	p.syncStateMu.Lock()
	p.hasConfiguredSeeds = len(uniqueSeeds) > 0
	p.syncStateMu.Unlock()
}

func (p *PeerServer) isSeedPeer(addr string) bool {
	if addr == "" {
		return false
	}
	p.seedMu.RLock()
	defer p.seedMu.RUnlock()
	if _, ok := p.seedAddrs[addr]; ok {
		return true
	}
	norm := normalizePeerEndpoint(addr)
	if _, ok := p.seedAddrs[norm]; ok {
		return true
	}
	for _, seed := range p.seedPeers {
		if seed == addr || normalizePeerEndpoint(seed) == norm {
			return true
		}
	}
	return false
}

// ReseedPeers (re)resolves the configured seeds and puts them back in the address book,
// clearing any unreachable cooldown on them. A lookup in progress ends when the server stops, so a
// slow or offline DNS server cannot hold up the shutdown.
func (p *PeerServer) ReseedPeers() {
	ctx, cancel := p.cycleContext()
	defer cancel()
	p.reseedPeers(ctx, false)
}

// IsLocalMainnet reports whether this PeerServer instance represents an isolated local Mainnet node.
func (p *PeerServer) IsLocalMainnet() bool {
	if p == nil {
		return false
	}
	canon, _, err := parseNetworkID(p.GetNetworkID())
	if err != nil {
		return false
	}
	return canon == "ARMX-MAINNET-1" && core.IsLocalMainnet()
}

func normalizePeerEndpoint(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
		port = ""
	} else {
		host = strings.Trim(host, "[]")
	}

	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}

	baseHost, zone, hasZone := strings.Cut(host, "%")
	if ip := net.ParseIP(baseHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			if port != "" {
				return ip4.String() + ":" + port
			}
			return ip4.String()
		}
		// Canonical compressed IPv6 format (preserving any non-empty zone ID inside brackets)
		zoneSuffix := ""
		if hasZone && zone != "" {
			zoneSuffix = "%" + zone
		}
		if port != "" {
			return "[" + ip.String() + zoneSuffix + "]:" + port
		}
		return "[" + ip.String() + zoneSuffix + "]"
	}

	lowerHost := strings.ToLower(host)
	if port != "" {
		return lowerHost + ":" + port
	}
	return lowerHost
}

// isIPLiteralEndpoint reports whether endpoint is a valid ip:port (or [ipv6]:port) literal.
func isIPLiteralEndpoint(endpoint string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil || port == "" {
		return false
	}
	return parseIPWithoutZone(host) != nil
}

// isSeedRefreshCurrent reports whether refreshGen is still the latest seed refresh generation.
func (p *PeerServer) isSeedRefreshCurrent(refreshGen uint64) bool {
	p.seedMu.RLock()
	defer p.seedMu.RUnlock()
	return p.seedRefreshGen == refreshGen
}

func (p *PeerServer) areEndpointsEquivalent(addr1, addr2 string) bool {
	if addr1 == addr2 {
		return true
	}
	n1 := normalizePeerEndpoint(addr1)
	n2 := normalizePeerEndpoint(addr2)
	if n1 == n2 {
		return true
	}

	if p == nil {
		return false
	}

	p.seedMu.RLock()
	defer p.seedMu.RUnlock()

	for _, a1 := range []string{addr1, n1} {
		if ips, ok := p.seedHostToIPs[a1]; ok {
			for _, ip := range ips {
				if normalizePeerEndpoint(ip) == n2 {
					return true
				}
			}
		}
		if hosts, ok := p.seedIPToHosts[a1]; ok {
			for _, h := range hosts {
				if normalizePeerEndpoint(h) == n2 {
					return true
				}
			}
		}
	}

	for _, a2 := range []string{addr2, n2} {
		if ips, ok := p.seedHostToIPs[a2]; ok {
			for _, ip := range ips {
				if normalizePeerEndpoint(ip) == n1 {
					return true
				}
			}
		}
		if hosts, ok := p.seedIPToHosts[a2]; ok {
			for _, h := range hosts {
				if normalizePeerEndpoint(h) == n1 {
					return true
				}
			}
		}
	}

	return false
}

// getDisplayAddress returns the user-facing display label for a peer endpoint [v1.0.6]
// DNS seeds have priority and are displayed as their DNS hostnames; public non-seed peers display as IP.
func (p *PeerServer) getDisplayAddress(addr string) string {
	if p == nil || addr == "" {
		return addr
	}
	norm := normalizePeerEndpoint(addr)

	p.seedMu.RLock()
	defer p.seedMu.RUnlock()

	// 1. If it matches a configured seed directly
	for _, seed := range p.seedPeers {
		if normalizePeerEndpoint(seed) == norm || strings.EqualFold(seed, addr) {
			return seed
		}
	}

	// 2. If it is a resolved IP of a known DNS seed
	for _, key := range []string{norm, addr} {
		if hosts, ok := p.seedIPToHosts[key]; ok && len(hosts) > 0 {
			return hosts[0]
		}
	}

	// 3. Otherwise, for public non-seed peers, display as normalized endpoint
	return norm
}

// getCanonicalPeerID returns the stable, deduplicated identity for a peer [v1.0.6]
// Prioritizes TOFU cert fingerprint when available; otherwise uses resolved endpoint identity.
func (p *PeerServer) getCanonicalPeerID(addr string, certFingerprint string) string {
	if certFingerprint != "" {
		return "fp:" + strings.ToLower(strings.TrimSpace(certFingerprint))
	}
	if p == nil || addr == "" {
		return "endpoint:" + addr
	}
	norm := normalizePeerEndpoint(addr)

	p.seedMu.RLock()
	defer p.seedMu.RUnlock()

	// If this is a DNS seed hostname that has resolved to IP(s),
	// canonical network identity is the resolved IP endpoint.
	for _, key := range []string{norm, addr} {
		if ips, ok := p.seedHostToIPs[key]; ok && len(ips) > 0 {
			return "endpoint:" + normalizePeerEndpoint(ips[0])
		}
	}

	// Otherwise, canonical identity is the normalized endpoint itself
	return "endpoint:" + norm
}

// getDialableAddress returns the canonical normalized ip:port endpoint used for dialing and TOFU.
// When a peer record is keyed by a resolved DNS seed hostname, it resolves via seedHostToIPs
// to its normalized IP endpoint while keeping getDisplayAddress separate for UI/gossip.
func (p *PeerServer) getDialableAddress(addr string) string {
	if p == nil || addr == "" {
		return addr
	}
	norm := normalizePeerEndpoint(addr)
	host, _, err := net.SplitHostPort(norm)
	if err == nil && net.ParseIP(host) != nil {
		return norm
	}

	p.seedMu.RLock()
	defer p.seedMu.RUnlock()
	for _, key := range []string{norm, addr} {
		if ips, ok := p.seedHostToIPs[key]; ok {
			for _, ip := range ips {
				normIP := normalizePeerEndpoint(ip)
				h, _, splitErr := net.SplitHostPort(normIP)
				if splitErr == nil && net.ParseIP(h) != nil {
					return normIP
				}
			}
		}
	}
	return norm
}

// isSeedEndpoint checks if an address corresponds to a known DNS seed or its resolved IP [v1.0.6]
func (p *PeerServer) isSeedEndpoint(addr string) bool {
	if p == nil || addr == "" {
		return false
	}
	norm := normalizePeerEndpoint(addr)
	p.seedMu.RLock()
	defer p.seedMu.RUnlock()

	for _, s := range p.seedPeers {
		if normalizePeerEndpoint(s) == norm || strings.EqualFold(s, addr) {
			return true
		}
	}
	for _, key := range []string{norm, addr} {
		if _, ok := p.seedIPToHosts[key]; ok {
			return true
		}
		if _, ok := p.seedAddrs[key]; ok {
			return true
		}
	}
	return false
}

// reseedPeers prints the resolved addresses only when verbose (first call at startup). It gives up
// once ctx is cancelled or the server is stopping.
func (p *PeerServer) reseedPeers(ctx context.Context, verbose bool) {
	if p.IsLocalMainnet() {
		return
	}
	stopped := func() bool { return ctx.Err() != nil || p.isShuttingDown() }
	p.seedMu.Lock()
	p.seedRefreshGen++
	refreshGen := p.seedRefreshGen
	seeds := append([]string(nil), p.seedPeers...)
	resolveSeed := p.resolveSeed
	p.seedMu.Unlock()
	if resolveSeed == nil {
		resolveSeed = resolveDNSSeed
	}

	hostToIPs := make(map[string][]string)
	ipToHosts := make(map[string][]string)
	ipToUniqueHosts := make(map[string]map[string]struct{})
	seedAddrs := make(map[string]struct{})
	seenSeeds := make(map[string]struct{})
	dnsFailedSeeds := make(map[string]string)

	recordResolved := func(seed, seedKey string, isHostnameSeed bool, addrs []string) int {
		uniqueIPs := make(map[string]struct{})
		count := 0
		for _, addr := range addrs {
			addr = strings.TrimSpace(addr)
			if addr == "" {
				continue
			}
			normalized := normalizePeerEndpoint(addr)
			if normalized == "" {
				continue
			}
			if isHostnameSeed && !isIPLiteralEndpoint(normalized) {
				continue
			}
			if _, exists := uniqueIPs[normalized]; exists {
				continue
			}
			uniqueIPs[normalized] = struct{}{}
			hostToIPs[seed] = append(hostToIPs[seed], addr)
			if seedKey != seed {
				hostToIPs[seedKey] = append(hostToIPs[seedKey], addr)
			}
			ipToHosts[addr] = append(ipToHosts[addr], seed)
			if normalized != addr {
				ipToHosts[normalized] = append(ipToHosts[normalized], seed)
			}
			if isHostnameSeed {
				if ipToUniqueHosts[normalized] == nil {
					ipToUniqueHosts[normalized] = make(map[string]struct{})
				}
				ipToUniqueHosts[normalized][seedKey] = struct{}{}
			}
			seedAddrs[addr] = struct{}{}
			seedAddrs[normalized] = struct{}{}
			count++
		}
		return count
	}

	for _, seed := range seeds {
		if stopped() {
			return
		}
		seedKey := normalizePeerEndpoint(seed)
		if _, exists := seenSeeds[seedKey]; exists {
			continue
		}
		seenSeeds[seedKey] = struct{}{}
		seedHost, _, splitErr := net.SplitHostPort(seedKey)
		isHostnameSeed := splitErr == nil && parseIPWithoutZone(seedHost) == nil
		resolved := resolveSeed(ctx, seed, verbose)
		if recordResolved(seed, seedKey, isHostnameSeed, resolved) == 0 && isHostnameSeed {
			dnsFailedSeeds[seedKey] = seed
		}
	}
	if stopped() {
		// An interrupted lookup falls back to the unresolved name; do not record that.
		return
	}

	applyReseededState := func() bool {
		p.lifecycleLock.RLock()
		defer p.lifecycleLock.RUnlock()
		if stopped() {
			return false
		}
		p.savePeersLock.Lock()
		defer p.savePeersLock.Unlock()

		p.seedMu.Lock()
		if refreshGen != p.seedRefreshGen {
			p.seedMu.Unlock()
			return false
		}
		// Retain previously resolved seed IPs and pins when DNS temporarily fails.
		for seedKey, seed := range dnsFailedSeeds {
			var prev []string
			for _, candidate := range p.seedHostToIPs[seed] {
				if isIPLiteralEndpoint(normalizePeerEndpoint(candidate)) {
					prev = append(prev, candidate)
				}
			}
			for _, candidate := range p.seedHostToIPs[seedKey] {
				if isIPLiteralEndpoint(normalizePeerEndpoint(candidate)) {
					prev = append(prev, candidate)
				}
			}
			if recordResolved(seed, seedKey, true, prev) == 0 {
				seedAddrs[seed] = struct{}{}
				if seedKey != "" {
					seedAddrs[seedKey] = struct{}{}
				}
			}
		}
		oldAddrs := p.seedAddrs
		p.seedAddrs = seedAddrs
		p.seedHostToIPs = hostToIPs
		p.seedIPToHosts = ipToHosts
		p.seedMu.Unlock()

		p.syncSeedPinsFromHostMap(hostToIPs)

		removedStalePeers := false
		if len(oldAddrs) > 0 {
			p.Lock.Lock()
			for staleAddr := range oldAddrs {
				if _, stillSeeded := seedAddrs[staleAddr]; stillSeeded {
					continue
				}
				if _, trusted := p.triedPeers[staleAddr]; !trusted {
					if _, exists := p.newPeers[staleAddr]; exists {
						delete(p.newPeers, staleAddr)
						removedStalePeers = true
					}
				}
			}
			p.rebuildPeersListLocked()
			p.Lock.Unlock()
		}
		if removedStalePeers {
			if err := p.savePeersLocked(); err != nil {
				fmt.Printf("[P2P] Failed to persist removal of stale DNS seed peers: %v\n", err)
			}
		}
		return true
	}

	if !applyReseededState() {
		return
	}

	for addr := range seedAddrs {
		if stopped() || !p.isSeedRefreshCurrent(refreshGen) {
			return
		}
		p.clearPeerUnreachable(addr)
		if err := p.AddPeer(addr); err != nil {
			fmt.Printf("[P2P] Failed to refresh DNS seed peer %s: %v\n", addr, err)
		}
	}

	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()
	if stopped() || !p.isSeedRefreshCurrent(refreshGen) {
		return
	}
	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()

	seedHostChanged := false
	if len(ipToUniqueHosts) > 0 {
		p.Lock.Lock()
		for addr := range seedAddrs {
			normAddr := normalizePeerEndpoint(addr)
			hosts := ipToUniqueHosts[normAddr]
			var assignedHost string
			if len(hosts) == 1 {
				for h := range hosts {
					assignedHost = h
				}
			}
			for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
				if table == nil {
					continue
				}
				for _, key := range []string{addr, normAddr} {
					if key == "" {
						continue
					}
					if info := table[key]; info != nil {
						nextHost := ""
						if len(hosts) == 1 {
							nextHost = assignedHost
						}
						if info.SeedHost != nextHost {
							info.SeedHost = nextHost
							seedHostChanged = true
						}
					}
				}
			}
		}
		p.Lock.Unlock()
	}

	if seedHostChanged {
		if err := p.savePeersLocked(); err != nil {
			fmt.Printf("[P2P] Failed to persist refreshed DNS seed peers: %v\n", err)
		}
	}
}

func (p *PeerServer) isPeerUnreachable(addr string) bool {
	if addr == "" {
		return false
	}
	p.reachabilityMu.Lock()
	defer p.reachabilityMu.Unlock()
	if p.unreachablePeers == nil {
		return false
	}
	now := time.Now()
	norm := normalizePeerEndpoint(addr)
	for _, key := range []string{addr, norm} {
		if key == "" {
			continue
		}
		exp, ok := p.unreachablePeers[key]
		if ok {
			if now.After(exp) {
				delete(p.unreachablePeers, key)
			} else {
				return true
			}
		}
	}
	return false
}

// isPeerStale reports whether a peer has not responded for >= 2 hours and has failed dials [v1.0.10]
func (p *PeerServer) isPeerStale(addr string) bool {
	if addr == "" || p.isSeedPeer(addr) {
		return false
	}
	norm := normalizePeerEndpoint(addr)
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	var info *PeerInfo
	for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
		if table == nil {
			continue
		}
		if pi := table[addr]; pi != nil {
			info = pi
			break
		}
		if norm != "" && norm != addr {
			if pi := table[norm]; pi != nil {
				info = pi
				break
			}
		}
	}
	if info == nil {
		return false
	}
	if info.Failures > 0 {
		if info.LastSeen.IsZero() {
			return true // failed without ever being successfully verified
		}
		if time.Since(info.LastSeen) >= MaxPeerInactivityDuration {
			return true
		}
	}
	return false
}

// isPeerVerified reports whether a peer is an authoritative seed or has been successfully verified (handshaked) by this node.
func (p *PeerServer) isPeerVerified(addr string) bool {
	if addr == "" {
		return false
	}
	if p.isSeedPeer(addr) {
		return true
	}
	norm := normalizePeerEndpoint(addr)
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
		if table == nil {
			continue
		}
		if pi, ok := table[addr]; ok && pi != nil && !pi.LastSeen.IsZero() {
			return true
		}
		if norm != "" && norm != addr {
			if pi, ok := table[norm]; ok && pi != nil && !pi.LastSeen.IsZero() {
				return true
			}
		}
	}
	return false
}

func (p *PeerServer) shouldSelfAnnounceTo(target string) bool {
	if p.IsLocalMainnet() {
		return false
	}
	if target == "" || p.Port == "" {
		return false
	}
	p.reachabilityMu.Lock()
	defer p.reachabilityMu.Unlock()
	if p.announcedPeers == nil {
		p.announcedPeers = make(map[string]time.Time)
	}
	now := time.Now()
	if last, ok := p.announcedPeers[target]; ok && now.Sub(last) < SelfAnnounceInterval {
		return false
	}
	p.announcedPeers[target] = now
	return true
}

// verifyAndAddInboundPeer asynchronously checks if a self-announced peer's P2P port is reachable
// from the outside before adding it to the address book and DHT. If unreachable (behind NAT/firewall),
// it caches the address in unreachablePeers so the node never wastes connections or spams logs.
func (p *PeerServer) verifyAndAddInboundPeer(candidateAddr string) {
	host, portStr, err := net.SplitHostPort(candidateAddr)
	if err != nil || host == "" || portStr == "" {
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return
	}
	candidateAddr = net.JoinHostPort(host, strconv.Itoa(port))
	if p.isShuttingDown() || p.isSelfPeerAddress(candidateAddr) || p.HasPeer(candidateAddr) || p.isPeerUnreachable(candidateAddr) {
		return
	}
	ip := net.ParseIP(host)
	if p.IsLocalMainnet() && !isLoopbackIP(ip) && !strings.EqualFold(host, "localhost") {
		return
	}
	if !p.networkAllowsPeerHost(host, ip) || p.IsBanned(host) {
		return
	}

	p.reachabilityMu.Lock()
	if p.probingPeers == nil {
		p.probingPeers = make(map[string]bool)
	}
	if p.probingPeers[candidateAddr] || len(p.probingPeers) >= maxConcurrentInboundProbes ||
		!p.takeInboundProbeLocked(ip, time.Now()) {
		p.reachabilityMu.Unlock()
		return
	}
	p.probingPeers[candidateAddr] = true
	p.reachabilityMu.Unlock()

	if !p.goTracked(func() {
		defer func() {
			p.reachabilityMu.Lock()
			delete(p.probingPeers, candidateAddr)
			p.reachabilityMu.Unlock()
		}()

		if p.isShuttingDown() {
			return
		}

		resp, err := p.QueryPeer(candidateAddr, Message{
			NetworkID: p.GetNetworkID(),
			Type:      "GET_HEIGHT",
		}, InboundProbeTimeout)
		if err != nil || resp == nil || resp.Type != "HEIGHT_RESPONSE" {
			// Local outbound slot saturation must not blacklist honest inbound peers for 2 hours.
			if errors.Is(err, errOutboundLimitExceeded) {
				// Keep the address, so that a later round of probeNewPeers can check it.
				if err := p.AddPeer(candidateAddr); err != nil {
					core.LogDebug(core.LogCategoryDiscovery, "Failed to store announced peer %s: %v", candidateAddr, err)
				}
				return
			}
			// Peer port is closed / behind NAT / unreachable; cache negative result to prevent retry spam.
			p.markPeerUnreachable(candidateAddr, UnreachablePeerCooldown)
			if sess := p.getExistingOutboundSession(candidateAddr); sess != nil {
				p.dropOutboundSession(candidateAddr, sess)
			}
			core.LogDebug(core.LogCategoryDiscovery, "Inbound peer %s is not reachable on P2P port (NAT/firewall); cooldown %v", candidateAddr, UnreachablePeerCooldown)
			return
		}

		var hr HeightResponse
		b, _ := json.Marshal(resp.Payload)
		_ = json.Unmarshal(b, &hr)

		p.clearPeerUnreachable(candidateAddr)
		if err := p.AddPeer(candidateAddr); err != nil {
			return
		}
		// The address book may have no room for the peer even now that it is verified.
		if err := p.RecordPeerSuccess(candidateAddr, hr.Height, resp.NetworkID); err == nil && p.HasPeer(candidateAddr) {
			if p.DHT != nil {
				p.DHT.Update(candidateAddr)
			}
			core.LogInfo(core.LogCategoryDiscovery, "Verified reachable public peer %s (height #%d) and added as relay node", candidateAddr, hr.Height)
		}
	}) {
		p.reachabilityMu.Lock()
		delete(p.probingPeers, candidateAddr)
		p.reachabilityMu.Unlock()
	}
}

func (p *PeerServer) registerOutboundConnSession(
	peerAddress string,
	conn net.Conn,
	release func(),
) (*outboundPeerSession, error) {
	// Acquire lifecycleLock (Level 1) BEFORE outboundMu and hold it through outboundSessions
	// insertion so StopWithTimeout cannot close sessions between the check and registration.
	p.lifecycleLock.RLock()
	if p.state == ServerStateStopping {
		p.lifecycleLock.RUnlock()
		_ = conn.Close()
		if release != nil {
			release()
		}
		return nil, errors.New("P2P server is stopping")
	}
	cycle := p.activeCycle
	if cycle != nil {
		cycle.connsMu.Lock()
		select {
		case <-cycle.quitChan:
			cycle.connsMu.Unlock()
			p.lifecycleLock.RUnlock()
			_ = conn.Close()
			if release != nil {
				release()
			}
			return nil, errors.New("P2P server cycle is stopping")
		default:
			cycle.activeConns[conn] = struct{}{}
		}
		cycle.connsMu.Unlock()
	}

	session := &outboundPeerSession{
		peerAddress: peerAddress,
		conn:        conn,
		reader:      bufio.NewReader(conn),
		cycle:       cycle,
		release:     release,
	}
	session.touch()

	var oldSession *outboundPeerSession
	p.outboundMu.Lock()
	if p.outboundSessions == nil {
		p.outboundSessions = make(map[string]*outboundPeerSession)
	}
	if existing := p.outboundSessions[peerAddress]; existing != nil && existing != session {
		oldSession = existing
	}
	p.outboundSessions[peerAddress] = session
	p.outboundMu.Unlock()
	p.lifecycleLock.RUnlock()

	if oldSession != nil {
		oldSession.close()
		if oldSession.cycle != nil {
			oldSession.cycle.connsMu.Lock()
			delete(oldSession.cycle.activeConns, oldSession.conn)
			oldSession.cycle.connsMu.Unlock()
		}
	}

	return session, nil
}

// registerStreamConn registers an outbound streaming connection with the active server cycle
// so Stop() forcibly closes it and unblocks any in-flight write or pacing sleep.
// If no server cycle is running (e.g., direct unit tests on a PeerServer struct), it returns
// a nil quitChan, a no-op unregister func, and ok=true unless the server is stopping.
func (p *PeerServer) registerStreamConn(conn net.Conn) (<-chan struct{}, func(), bool) {
	p.lifecycleLock.RLock()
	if p.state == ServerStateStopping {
		p.lifecycleLock.RUnlock()
		return nil, func() {}, false
	}
	cycle := p.activeCycle
	if cycle == nil {
		p.lifecycleLock.RUnlock()
		return nil, func() {}, true
	}
	cycle.connsMu.Lock()
	select {
	case <-cycle.quitChan:
		cycle.connsMu.Unlock()
		p.lifecycleLock.RUnlock()
		return nil, func() {}, false
	default:
		cycle.activeConns[conn] = struct{}{}
	}
	quitCh := cycle.quitChan
	cycle.connsMu.Unlock()
	p.lifecycleLock.RUnlock()

	var once sync.Once
	unregister := func() {
		once.Do(func() {
			cycle.connsMu.Lock()
			delete(cycle.activeConns, conn)
			cycle.connsMu.Unlock()
		})
	}
	return quitCh, unregister, true
}

func (p *PeerServer) getOrCreateOutboundSessionWithStatus(
	peerAddress string,
	timeout time.Duration,
) (*outboundPeerSession, bool, error) {
	if p.isPeerBanned(peerAddress) {
		// Close a session opened before the ban instead of reusing it.
		if session := p.getExistingOutboundSession(peerAddress); session != nil {
			p.dropOutboundSession(peerAddress, session)
		}
		return nil, false, errPeerBanned
	}
	p.outboundMu.Lock()
	if p.outboundSessions == nil {
		p.outboundSessions = make(map[string]*outboundPeerSession)
	}
	if session := p.outboundSessions[peerAddress]; session != nil {
		if !session.isClosed() {
			p.outboundMu.Unlock()
			return session, true, nil
		}
		delete(p.outboundSessions, peerAddress)
	}

	if p.inflightDials == nil {
		p.inflightDials = make(map[string]*inflightPeerDial)
	}
	if inflight := p.inflightDials[peerAddress]; inflight != nil {
		done := inflight.done
		p.outboundMu.Unlock()
		<-done
		if inflight.err != nil {
			return nil, false, inflight.err
		}
		if inflight.session != nil && !inflight.session.isClosed() {
			return inflight.session, true, nil
		}
		return nil, false, errSessionClosed
	}

	inflight := &inflightPeerDial{
		done: make(chan struct{}),
	}
	p.inflightDials[peerAddress] = inflight
	p.outboundMu.Unlock()

	defer func() {
		p.outboundMu.Lock()
		if p.inflightDials[peerAddress] == inflight {
			delete(p.inflightDials, peerAddress)
		}
		close(inflight.done)
		p.outboundMu.Unlock()
	}()

	conn, release, err := p.DialPeer(peerAddress, timeout)
	if err != nil {
		inflight.err = err
		return nil, false, err
	}

	session, err := p.registerOutboundConnSession(peerAddress, conn, release)
	if err != nil {
		inflight.err = err
		return nil, false, err
	}

	inflight.session = session
	return session, false, nil
}

func (p *PeerServer) dropOutboundSession(
	peerAddress string,
	session *outboundPeerSession,
) {
	if session == nil {
		return
	}

	p.outboundMu.Lock()
	if p.outboundSessions[peerAddress] == session {
		delete(p.outboundSessions, peerAddress)
	}
	p.outboundMu.Unlock()

	session.close()

	if session.cycle != nil {
		session.cycle.connsMu.Lock()
		delete(session.cycle.activeConns, session.conn)
		session.cycle.connsMu.Unlock()
	}
}

// evictOutboundSession closes and removes the least-recently-used idle outbound session among those
// that mayEvict accepts (preferring non-seed sessions without recent non-heartbeat traffic) to free
// an outbound slot. Candidate snapshots are released from outboundMu before calling mayEvict,
// isSeedEndpoint and sess.close() so lock ordering never nests
// outboundMu -> Lock/seedMu/cycle.connsMu/connLock.
func (p *PeerServer) evictOutboundSession(excludeAddr string, mayEvict func(addr string) bool) bool {
	type evictCandidate struct {
		addr     string
		sess     *outboundPeerSession
		lastApp  int64
		lastUsed int64
		isSeed   bool
	}

	p.outboundMu.Lock()
	candidates := make([]evictCandidate, 0, len(p.outboundSessions))
	for addr, sess := range p.outboundSessions {
		if addr == excludeAddr || sess == nil || sess.isClosed() {
			continue
		}
		candidates = append(candidates, evictCandidate{
			addr:     addr,
			sess:     sess,
			lastApp:  sess.lastAppActivity(),
			lastUsed: sess.lastUsed.Load(),
		})
	}
	p.outboundMu.Unlock()

	allowed := candidates[:0]
	for _, c := range candidates {
		if mayEvict(c.addr) {
			c.isSeed = p.isSeedEndpoint(c.addr)
			allowed = append(allowed, c)
		}
	}
	candidates = allowed
	if len(candidates) == 0 {
		return false
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].isSeed != candidates[j].isSeed {
			return !candidates[i].isSeed
		}
		if candidates[i].lastApp != candidates[j].lastApp {
			return candidates[i].lastApp < candidates[j].lastApp
		}
		if candidates[i].lastUsed != candidates[j].lastUsed {
			return candidates[i].lastUsed < candidates[j].lastUsed
		}
		return candidates[i].addr < candidates[j].addr
	})

	for _, c := range candidates {
		var evicted *outboundPeerSession
		p.outboundMu.Lock()
		if current := p.outboundSessions[c.addr]; current == c.sess && current != nil && !current.isClosed() {
			if current.mu.TryLock() {
				delete(p.outboundSessions, c.addr)
				evicted = current
				current.mu.Unlock()
			}
		}
		p.outboundMu.Unlock()

		if evicted != nil {
			evicted.close()
			return true
		}
	}
	return false
}

func (p *PeerServer) closeOutboundSessions(cycle *serverCycle) {
	p.outboundMu.Lock()

	var sessions []*outboundPeerSession

	for address, session := range p.outboundSessions {
		if cycle == nil || session.cycle == nil || session.cycle == cycle {
			delete(p.outboundSessions, address)
			sessions = append(sessions, session)
		}
	}

	p.outboundMu.Unlock()

	for _, session := range sessions {
		session.close()

		if session.cycle != nil {
			session.cycle.connsMu.Lock()
			delete(session.cycle.activeConns, session.conn)
			session.cycle.connsMu.Unlock()
		}
	}
}

func (p *PeerServer) outboundSessionAddresses(
	cycle *serverCycle,
) []string {
	p.outboundMu.Lock()
	defer p.outboundMu.Unlock()

	addresses := make([]string, 0, len(p.outboundSessions))

	for address, session := range p.outboundSessions {
		if (cycle == nil || session.cycle == nil || session.cycle == cycle) && !session.isClosed() {
			addresses = append(addresses, address)
		}
	}

	return addresses
}

func (s *outboundPeerSession) roundTrip(
	msgData []byte,
	timeout time.Duration,
) (string, error) {
	if s == nil {
		return "", errSessionClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed.Load() || s.conn == nil || s.reader == nil {
		return "", errSessionClosed
	}

	if err := s.conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		s.close()
		return "", err
	}
	defer func() {
		if !s.closed.Load() && s.conn != nil {
			_ = s.conn.SetDeadline(time.Time{})
		}
	}()

	if _, err := s.conn.Write(append(msgData, '\n')); err != nil {
		s.close()
		return "", err
	}

	line, err := readBoundedLine(s.reader, MaxSessionRespBytes)
	if err != nil {
		s.close()
		return "", err
	}

	s.touch()
	return line, nil
}

func (s *outboundPeerSession) readNextLine(timeout time.Duration) (string, error) {
	if s == nil {
		return "", errSessionClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed.Load() || s.conn == nil || s.reader == nil {
		return "", errSessionClosed
	}

	if err := s.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		s.close()
		return "", err
	}
	defer func() {
		if !s.closed.Load() && s.conn != nil {
			_ = s.conn.SetReadDeadline(time.Time{})
		}
	}()

	line, err := readBoundedLine(s.reader, MaxSessionRespBytes)
	if err != nil {
		s.close()
		return "", err
	}

	s.touch()
	return line, nil
}

func (s *outboundPeerSession) send(
	msgData []byte,
	timeout time.Duration,
) error {
	if s == nil {
		return errSessionClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed.Load() || s.conn == nil {
		return errSessionClosed
	}

	if err := s.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		s.close()
		return err
	}
	defer func() {
		if !s.closed.Load() && s.conn != nil {
			_ = s.conn.SetWriteDeadline(time.Time{})
		}
	}()

	if _, err := s.conn.Write(append(msgData, '\n')); err != nil {
		s.close()
		return err
	}

	s.touch()
	return nil
}

// isTxSeen checks if a transaction has already been seen or queued
func (p *PeerServer) isTxSeen(txHash string) bool {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	if p.seenTxs == nil {
		return false
	}
	seenAt, exists := p.seenTxs[txHash]
	if exists && time.Since(seenAt) > seenTxTTL {
		delete(p.seenTxs, txHash)
		return false
	}
	return exists
}

// forgetTxSeen removes a transaction from the seen set once this node no longer holds it, so a
// later relay of the same transaction is processed again instead of being dropped as a duplicate.
func (p *PeerServer) forgetTxSeen(txHash string) {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	delete(p.seenTxs, txHash)
}

// evictOldestTimeMapEntries evicts oldest entries until len(m) <= targetMax (caller holds leaf lock).
func evictOldestTimeMapEntries(m map[string]time.Time, targetMax int) {
	if targetMax < 0 {
		targetMax = 0
	}
	if len(m) <= targetMax {
		return
	}
	type timedKey struct {
		key string
		ts  time.Time
	}
	entries := make([]timedKey, 0, len(m))
	for k, ts := range m {
		entries = append(entries, timedKey{key: k, ts: ts})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].ts.Equal(entries[j].ts) {
			return entries[i].ts.Before(entries[j].ts)
		}
		return entries[i].key < entries[j].key
	})
	excess := len(m) - targetMax
	for i := 0; i < excess && i < len(entries); i++ {
		delete(m, entries[i].key)
	}
}

// markTxSeen records a transaction hash after verification or queuing, enforcing stale TTL and maxSeenTxs eviction [N-17]
func (p *PeerServer) markTxSeen(txHash string) {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	if p.seenTxs == nil {
		p.seenTxs = make(map[string]time.Time)
	}
	now := time.Now()
	if _, exists := p.seenTxs[txHash]; !exists && len(p.seenTxs) >= maxSeenTxs {
		for h, t := range p.seenTxs {
			if now.Sub(t) > seenTxTTL {
				delete(p.seenTxs, h)
			}
		}
		if len(p.seenTxs) >= maxSeenTxs {
			evictOldestTimeMapEntries(p.seenTxs, batchEvictionTarget(maxSeenTxs))
		}
	}
	p.seenTxs[txHash] = now
}

const txRelayRetryTTL = 10 * time.Minute

// pruneRelayedTxsLocked purges expired relay claims and, when more than targetMax transactions remain,
// evicts the oldest down to batchEvictionTarget(targetMax). The caller holds p.relayLock.
func (p *PeerServer) pruneRelayedTxsLocked(now time.Time, targetMax int) {
	if len(p.relayedTxs) == 0 {
		return
	}
	for hash, claims := range p.relayedTxs {
		for addr, claimedAt := range claims {
			if now.Sub(claimedAt) >= txRelayRetryTTL {
				delete(claims, addr)
			}
		}
		if len(claims) == 0 {
			delete(p.relayedTxs, hash)
		}
	}
	if targetMax >= 0 && len(p.relayedTxs) > targetMax {
		type relayBucket struct {
			hash   string
			newest time.Time
		}
		buckets := make([]relayBucket, 0, len(p.relayedTxs))
		for hash, claims := range p.relayedTxs {
			var newest time.Time
			for _, claimedAt := range claims {
				if claimedAt.After(newest) {
					newest = claimedAt
				}
			}
			buckets = append(buckets, relayBucket{hash: hash, newest: newest})
		}
		sort.Slice(buckets, func(i, j int) bool {
			if !buckets[i].newest.Equal(buckets[j].newest) {
				return buckets[i].newest.Before(buckets[j].newest)
			}
			return buckets[i].hash < buckets[j].hash
		})
		excess := len(p.relayedTxs) - batchEvictionTarget(targetMax)
		for i := 0; i < excess && i < len(buckets); i++ {
			delete(p.relayedTxs, buckets[i].hash)
		}
	}
}

// claimTxRelay atomically claims a relay attempt for one transaction and peer using lazy per-entry expiry.
func (p *PeerServer) claimTxRelay(
	txHash string,
	peer string,
) (time.Time, bool) {
	p.relayLock.Lock()
	defer p.relayLock.Unlock()

	if p.relayedTxs == nil {
		p.relayedTxs = make(map[string]map[string]time.Time)
	}

	now := time.Now()
	claims := p.relayedTxs[txHash]
	if claims != nil {
		if claimedAt, exists := claims[peer]; exists {
			if now.Sub(claimedAt) < txRelayRetryTTL {
				return time.Time{}, false
			}
			delete(claims, peer)
		}
	} else {
		if len(p.relayedTxs) >= maxRelayedTxs {
			p.pruneRelayedTxsLocked(now, maxRelayedTxs-1)
		}
		claims = p.relayedTxs[txHash]
		if claims == nil {
			claims = make(map[string]time.Time)
			p.relayedTxs[txHash] = claims
		}
	}

	claims[peer] = now
	return now, true
}

// releaseTxRelay releases only the claim owned by this attempt.
func (p *PeerServer) releaseTxRelay(
	txHash string,
	peer string,
	claimTime time.Time,
) {
	p.relayLock.Lock()
	defer p.relayLock.Unlock()

	claims := p.relayedTxs[txHash]
	if claims == nil {
		return
	}

	// Do not delete a newer claim created after this attempt expired.
	if current, exists := claims[peer]; !exists || !current.Equal(claimTime) {
		return
	}

	delete(claims, peer)

	if len(claims) == 0 {
		delete(p.relayedTxs, txHash)
	}
}

// isBlockSeen checks if a block has already been processed or stored without marking
func (p *PeerServer) isBlockSeen(blkHash string) bool {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	if p.seenBlks == nil {
		return false
	}
	_, exists := p.seenBlks[blkHash]
	return exists
}

// markBlockSeen records a block hash after verification or orphan buffering, enforcing stale TTL and maxSeenBlks eviction [N-17]
func (p *PeerServer) markBlockSeen(blkHash string) {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	p.markBlockSeenLocked(blkHash, time.Now())
}

func (p *PeerServer) markBlockSeenLocked(blkHash string, now time.Time) {
	if p.seenBlks == nil {
		p.seenBlks = make(map[string]time.Time)
	}
	if _, exists := p.seenBlks[blkHash]; !exists && len(p.seenBlks) >= maxSeenBlks {
		for h, t := range p.seenBlks {
			if now.Sub(t) > seenBlkTTL {
				delete(p.seenBlks, h)
			}
		}
		if len(p.seenBlks) >= maxSeenBlks {
			evictOldestTimeMapEntries(p.seenBlks, batchEvictionTarget(maxSeenBlks))
		}
	}
	p.seenBlks[blkHash] = now
}

// isBlockSeenOrMark atomically checks if blkHash was recently seen and marks it if not.
func (p *PeerServer) isBlockSeenOrMark(blkHash string) bool {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	now := time.Now()
	if p.seenBlks != nil {
		if seenAt, exists := p.seenBlks[blkHash]; exists {
			if now.Sub(seenAt) <= seenBlkTTL {
				return true
			}
			delete(p.seenBlks, blkHash)
		}
	}
	p.markBlockSeenLocked(blkHash, now)
	return false
}

// claimBlock reserves blkHash for the caller, waiting while another goroutine processes a block
// with the same header hash. The caller must check the seen, orphan, and negative sets after the
// claim, since the previous holder may have just updated them. Waiting rather than dropping the
// second copy matters when the first one was altered: its rejection says nothing about the hash,
// and the second copy may be the valid block. The returned function releases the claim.
func (p *PeerServer) claimBlock(blkHash string) (release func()) {
	for {
		p.seenLock.Lock()
		busy, taken := p.inFlightBlks[blkHash]
		if !taken {
			if p.inFlightBlks == nil {
				p.inFlightBlks = make(map[string]chan struct{})
			}
			done := make(chan struct{})
			p.inFlightBlks[blkHash] = done
			p.seenLock.Unlock()
			return func() {
				p.seenLock.Lock()
				delete(p.inFlightBlks, blkHash)
				p.seenLock.Unlock()
				close(done)
			}
		}
		p.seenLock.Unlock()
		<-busy
	}
}

// tipMovedFrom reports whether the chain tip is no longer tipHash. A block validated as the
// successor of tipHash that failed after the tip moved failed because of the race, not because of
// its content, so neither its hash nor its sender is penalised.
func (p *PeerServer) tipMovedFrom(tipHash string) bool {
	p.Blockchain.Lock.RLock()
	defer p.Blockchain.Lock.RUnlock()
	return p.Blockchain.GetLatestBlockUnsafe().Hash != tipHash
}

// isBlockNegativeCached checks whether a block hash is known to be invalid [T2].
func (p *PeerServer) isBlockNegativeCached(blkHash string) bool {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	if p.negativeBlks == nil {
		return false
	}
	exp, exists := p.negativeBlks[blkHash]
	if !exists {
		return false
	}
	if time.Now().After(exp) {
		delete(p.negativeBlks, blkHash)
		return false
	}
	return true
}

// markBlockNegative adds an invalid block hash to the bounded negative cache [T2].
func (p *PeerServer) markBlockNegative(blkHash string) {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	if p.negativeBlks == nil {
		p.negativeBlks = make(map[string]time.Time)
	}
	now := time.Now()
	// Prune if cache exceeds 1024 entries
	if len(p.negativeBlks) >= 1024 {
		for h, exp := range p.negativeBlks {
			if now.After(exp) {
				delete(p.negativeBlks, h)
			}
		}
		// If still too large, drop half to bound memory
		if len(p.negativeBlks) >= 1024 {
			count := 0
			for h := range p.negativeBlks {
				delete(p.negativeBlks, h)
				count++
				if count >= 512 {
					break
				}
			}
		}
	}
	p.negativeBlks[blkHash] = now.Add(10 * time.Minute)
}

// canTriggerSync enforces a cooldown per peer IP (1 sync per 30 seconds) [T3].
func (p *PeerServer) canTriggerSync(peerHost string) bool {
	p.seenLock.Lock()
	defer p.seenLock.Unlock()
	if p.syncCooldowns == nil {
		p.syncCooldowns = make(map[string]time.Time)
	}
	now := time.Now()
	if last, exists := p.syncCooldowns[peerHost]; exists {
		if now.Sub(last) < 30*time.Second {
			return false
		}
	}
	p.syncCooldowns[peerHost] = now
	return true
}

// AddOrphanBlock validates header PoW, target bounds, and Merkle root before caching orphan block keyed by Block.Hash [N-17, T3]
func (p *PeerServer) AddOrphanBlock(b core.Block, peerIP string) bool {
	calcHash, err := b.CalculateHashWithError()
	if err != nil {
		p.AddBanScore(peerIP, 20)
		return false
	}
	return p.addOrphanBlock(b, calcHash, peerIP)
}

// addOrphanBlock is AddOrphanBlock with b's already computed header hash, so a block received from
// a peer is not hashed again on the way to the orphan buffer.
func (p *PeerServer) addOrphanBlock(b core.Block, calcHash, peerIP string) bool {
	// 1. Header PoW and Merkle validation before storing [N-17]
	if !headerMeetsPoW(&b, calcHash) {
		// Without its parent, a historical block whose target may exceed the limit cannot be told
		// apart from a forged one. It is not buffered, but an honest peer that sends the early chain
		// to a new node must not be banned for it. Such blocks arrive through the chain sync.
		if !mayExceedTargetLimit(b.Index) || !headerMeetsClaimedTarget(&b, calcHash) {
			p.AddBanScore(peerIP, 20)
		}
		return false
	}

	// If parent block is already known in our local chain, the height must follow it and the target
	// must be exactly ExpectedTarget [T3]
	if p.Blockchain != nil {
		p.Blockchain.Lock.RLock()
		// Unsafe variant: RLock is already held; a nested RLock deadlocks behind a pending writer.
		if parentBlock, err := p.Blockchain.GetBlockByHashUnsafe(b.PrevHash); err == nil && parentBlock != nil {
			if b.Index != parentBlock.Index+1 {
				p.Blockchain.Lock.RUnlock()
				p.AddBanScore(peerIP, 20)
				return false
			}
			chainPrefix := p.Blockchain.Chain
			if b.Index <= len(chainPrefix) {
				chainPrefix = chainPrefix[:b.Index]
			}
			expectedTarget := core.CalculateExpectedTargetForCandidate(chainPrefix, b.Index, b.Timestamp)
			expectedTargetHex := fmt.Sprintf("%064x", expectedTarget)
			if b.Target != expectedTargetHex || !core.HashMeetsTarget(calcHash, expectedTarget) {
				p.Blockchain.Lock.RUnlock()
				p.AddBanScore(peerIP, 20)
				return false
			}
		}
		p.Blockchain.Lock.RUnlock()
	}

	// Screen the body with the context-free checks PreCheckBlock applies to tip successors, then
	// require every field to be bound to the header hash. The buffer is keyed by that hash, so a
	// copy with content its header does not commit to must not take the place of the valid block.
	netID := core.NetworkID()
	if p.Blockchain != nil {
		netID = p.Blockchain.GetNetworkID()
		if _, err := p.Blockchain.PreCheckBlockStructureWithHash(&b, calcHash); err != nil {
			p.AddBanScore(peerIP, 20)
			return false
		}
	}
	if err := core.CheckHeaderBinding(&b, calcHash, netID); err != nil {
		p.AddBanScore(peerIP, 20)
		return false
	}

	p.orphanLock.Lock()
	defer p.orphanLock.Unlock()
	if p.orphanBlocks == nil {
		p.orphanBlocks = make(map[string]*orphanBlockEntry)
	}
	now := time.Now()
	p.pruneOrphanBlocksLocked(now)

	// Per-peer limit check [N-17]
	peerCount := 0
	for _, entry := range p.orphanBlocks {
		if entry.PeerIP == peerIP {
			peerCount++
		}
	}
	if peerCount >= MaxOrphanBlocksPerPeer {
		return false
	}

	// Global limit [N-17]
	if len(p.orphanBlocks) >= MaxOrphanBlocks {
		if victim, ok := fairEvictionVictim(p.orphanBlocks, func(e *orphanBlockEntry) (string, time.Time) {
			return e.PeerIP, e.AddedAt
		}); ok {
			delete(p.orphanBlocks, victim)
		}
	}

	// Keyed by the recomputed header hash. The block is not marked seen here: only a block that
	// joins the active chain is, so an orphan that later fails validation cannot keep the honest
	// block with the same header out. HasOrphanBlock deduplicates while it is buffered.
	p.orphanBlocks[calcHash] = &orphanBlockEntry{
		Block:   b,
		PeerIP:  peerIP,
		AddedAt: now,
	}
	return true
}

// pruneOrphanBlocksLocked drops orphan blocks older than OrphanBlockExpiry; the caller holds
// p.orphanLock. Without it, blocks whose parent never arrives would hold their sender's quota and
// their memory until the buffer fills up.
func (p *PeerServer) pruneOrphanBlocksLocked(now time.Time) {
	for h, entry := range p.orphanBlocks {
		if now.Sub(entry.AddedAt) > OrphanBlockExpiry {
			delete(p.orphanBlocks, h)
		}
	}
}

// fairEvictionVictim returns the key of the oldest entry among those of the peer(s) holding the
// most entries, so a peer filling a shared buffer displaces its own entries before those of
// low-volume peers. info returns an entry's peer IP and insertion time.
func fairEvictionVictim[E any](entries map[string]E, info func(E) (string, time.Time)) (string, bool) {
	counts := make(map[string]int)
	topCount := 0
	for _, entry := range entries {
		peer, _ := info(entry)
		counts[peer]++
		topCount = max(topCount, counts[peer])
	}
	var victim string
	var oldest time.Time
	found := false
	for key, entry := range entries {
		peer, addedAt := info(entry)
		if counts[peer] == topCount && (!found || addedAt.Before(oldest)) {
			victim, oldest, found = key, addedAt, true
		}
	}
	return victim, found
}

// HasOrphanBlock checks if an unexpired orphan block is present in buffer [N-17]
func (p *PeerServer) HasOrphanBlock(blkHash string) bool {
	p.orphanLock.Lock()
	defer p.orphanLock.Unlock()
	entry, ok := p.orphanBlocks[blkHash]
	return ok && time.Since(entry.AddedAt) <= OrphanBlockExpiry
}

// processOrphans recursively attaches matching orphans whose PrevHash == parentHash [N-17]
func (p *PeerServer) processOrphans(parentHash string) {
	p.orphanLock.Lock()
	if p.orphanBlocks == nil {
		p.orphanLock.Unlock()
		return
	}
	var readyBlocks []core.Block
	for h, entry := range p.orphanBlocks {
		if entry.Block.PrevHash == parentHash {
			readyBlocks = append(readyBlocks, entry.Block)
			delete(p.orphanBlocks, h)
		}
	}
	p.orphanLock.Unlock()

	for _, orphan := range readyBlocks {
		if p.Blockchain.ValidateAndAddBlock(orphan) {
			p.markBlockSeen(orphan.Hash)
			go p.RelayBlock(orphan, "")
			p.processOrphans(orphan.Hash)
			p.processOrphanTxs()
		}
	}
}

// ProcessIncomingBlock validates and handles an incoming block from the network [T2, T3].
// Inexpensive structural and PoW checks are performed without write lock and without cloning state.
func (p *PeerServer) ProcessIncomingBlock(block core.Block, remoteIP string, remoteAddr string) bool {
	// Stage 0: checks that cost nothing, before the header is hashed.
	if !headerFieldsWellFormed(&block) {
		p.AddBanScore(remoteIP, 20)
		return false
	}
	if p.Blockchain != nil {
		p.Blockchain.Lock.RLock()
		tip := p.Blockchain.GetLatestBlockUnsafe().Index
		p.Blockchain.Lock.RUnlock()
		// A peer that is far behind or on a stale branch can relay such a block honestly, so it is
		// dropped without ban score, as in handlePushedBlocks.
		if belowReorgWindow(block.Index, tip) {
			debugLogf("[P2P] Dropped block #%d from %s: more than %d blocks below tip #%d",
				block.Index, remoteAddr, core.MaxReorganizationDepth, tip)
			return false
		}
	}

	calcHash, err := block.CalculateHashWithError()
	if err != nil {
		p.AddBanScore(remoteIP, 20)
		return false
	}

	// Several peers relay a new block at the same moment. Handle one copy at a time, so the others
	// find it accepted instead of failing validation against a tip that already includes it.
	release := p.claimBlock(calcHash)
	defer release()

	// A block this node holds is never misbehaviour, so this check precedes the negative cache.
	if p.isBlockSeen(calcHash) || p.HasOrphanBlock(calcHash) {
		return false
	}

	// Reject immediately if the block is already recorded in negative cache [T2]
	if p.isBlockNegativeCached(calcHash) {
		p.AddBanScore(remoteIP, 5)
		return false
	}

	if p.Blockchain == nil {
		return false
	}

	p.Blockchain.Lock.RLock()
	latest := p.Blockchain.GetLatestBlockUnsafe()
	p.Blockchain.Lock.RUnlock()

	if block.Index == latest.Index+1 && block.PrevHash == latest.Hash {
		// Stage 1 Pre-check: Inexpensive validation without write lock or state clone [T2]
		if err := p.Blockchain.PreCheckBlockWithHash(&block, calcHash); err != nil {
			p.handleIncomingBlockRejection(remoteIP, &block, calcHash, err)
			debugLogf("[P2P] Pre-check rejected block #%d from %s: %v", block.Index, remoteAddr, err)
			return false
		}

		// Stage 2: Full consensus validation and state transition [T2]
		if ok, addErr := p.Blockchain.ValidateAndAddBlockWithError(block); ok {
			p.markBlockSeen(calcHash)
			hashPrefix := calcHash
			if len(hashPrefix) > 16 {
				hashPrefix = hashPrefix[:16] + "..."
			}
			dt := block.Timestamp - latest.Timestamp
			// ahead > 0 means the header timestamp is later than this node's clock at receipt.
			ahead := block.Timestamp - time.Now().Unix()
			core.LogInfo(core.LogCategoryValidation, "Block #%d accepted from %s | hash: %s | txs: %d | diff: %s | dt: %ds | ahead: %ds",
				block.Index, remoteAddr, hashPrefix, len(block.Transactions), core.FormatDifficulty(block.GetTarget()), dt, ahead)
			go p.RelayBlock(block, remoteAddr)
			p.processOrphans(calcHash)
			p.processOrphanTxs()
			return true
		} else {
			// Failed full validation (e.g. invalid tx signature, state double-spend, timestamp)
			p.handleIncomingBlockRejection(remoteIP, &block, calcHash, addErr)
			return false
		}
	} else if block.Index > latest.Index {
		// Orphan block or local chain is behind; save orphan and trigger sync [N-17, T3]
		if p.addOrphanBlock(block, calcHash, remoteIP) {
			prevPrefix := block.PrevHash
			if len(prevPrefix) > 16 {
				prevPrefix = prevPrefix[:16] + "..."
			}
			core.LogInfo(core.LogCategoryValidation, "Valid orphan block #%d cached from %s | prev: %s. Initiating catch-up sync...",
				block.Index, remoteAddr, prevPrefix)
			p.triggerCatchUpSync(remoteIP, remoteAddr)
			return true
		}
		// If orphan was rejected, do NOT trigger sync! [T3]
		return false
	} else if block.Index <= latest.Index && block.Index > 0 {
		// Competing block on an alternate fork at equal or lower height [N-14]
		if _, err := p.Blockchain.GetBlockByHash(calcHash); err != nil {
			if p.addOrphanBlock(block, calcHash, remoteIP) {
				hashPrefix := calcHash
				if len(hashPrefix) > 16 {
					hashPrefix = hashPrefix[:16] + "..."
				}
				core.LogInfo(core.LogCategoryValidation, "Competing fork block #%d received from %s | hash: %s (local tip: #%d). Initiating fork sync...",
					block.Index, remoteAddr, hashPrefix, latest.Index)
				p.triggerCatchUpSync(remoteIP, remoteAddr)
				return true
			}
		}
	}

	return false
}

// checkOrphanTxPolicy applies the mempool size and relay-fee limits to a transaction before it is
// held as an orphan or marked seen. The orphan path must not rely on AddTransaction having checked
// them first: an orphan that could never be promoted would otherwise occupy the seen set and the
// orphan pool under the same transaction hash as a promotable copy.
func (p *PeerServer) checkOrphanTxPolicy(tx *core.Transaction) error {
	nextHeight := 1
	if h := p.Blockchain.GetHeight(); h >= 0 {
		nextHeight = h + 1
	}
	if size := core.EffectiveTxSize(tx, nextHeight); size <= 0 || size > core.MaxTxSize {
		return fmt.Errorf("effective size %d bytes outside (0, %d]", size, core.MaxTxSize)
	}
	feeSize := core.FeeEffectiveTxSize(tx, nextHeight)
	if minFee := core.CalculateMinMempoolFee(feeSize); tx.Fee < minFee {
		return fmt.Errorf("fee %d below required relay fee %d for %d bytes", tx.Fee, minFee, feeSize)
	}
	return nil
}

// checkOrphanTxNonce reports why tx, refused by the mempool for its nonce, cannot be held until its
// predecessors arrive. Only a nonce ahead of the sender's next one, by at most MaxOrphanTxNonceGap,
// can become valid that way. A nonce equal to the next one passes: the predecessor was admitted
// after the mempool refused tx.
func (p *PeerServer) checkOrphanTxNonce(tx *core.Transaction) error {
	next := p.Blockchain.GetPendingNonce(tx.Sender) + 1
	if tx.Nonce < next {
		return fmt.Errorf("nonce %d is already used (next: %d)", tx.Nonce, next)
	}
	if tx.Nonce-next > MaxOrphanTxNonceGap {
		return fmt.Errorf("nonce %d is more than %d ahead of the next nonce %d", tx.Nonce, MaxOrphanTxNonceGap, next)
	}
	return nil
}

// ProcessIncomingTx validates and adds tx to mempool, or holds out-of-order nonces in orphan pool [N-17].
// The seen set is keyed by WitnessHashHex: copies that share HashHex but differ in encoding are each
// evaluated on their own instead of the first arrival hiding the others.
func (p *PeerServer) ProcessIncomingTx(tx core.Transaction, peerIP string) bool {
	if p.Blockchain == nil {
		return false
	}
	txHash := tx.HashHex()
	seenKey := tx.WitnessHashHex()
	if p.isTxSeen(seenKey) {
		return false
	}

	// Signing is randomized, so a sender can make any number of valid copies of one transaction that
	// differ only in their signature. Copies of a transaction this node already holds are dropped
	// before the signature check. A held orphan has passed that check itself, so it cannot hide a
	// valid copy; the copy is not marked seen, because it was not checked.
	if p.HasOrphanTx(txHash) {
		return true
	}
	if next := p.Blockchain.GetPendingNonce(tx.Sender) + 1; tx.Nonce < next {
		core.LogDebug(core.LogCategoryMempool, "Dropped transaction %s from peer %s: nonce %d is already used (next: %d)",
			txHash, peerIP, tx.Nonce, next)
		return false
	}

	success, msg := p.Blockchain.AddTransaction(tx)
	if success {
		core.LogInfo(core.LogCategoryMempool, "Accepted transaction %s from peer %s",
			txHash, peerIP)

		p.markTxSeen(seenKey)
		go p.RelayTransaction(tx, peerIP)
		p.processOrphanTxs()
		return true
	}

	if msg == core.TxRejectInvalidSignature && peerIP != "" {
		p.AddBanScore(extractHost(peerIP), invalidTxSignatureBanScore)
	}

	// Hold out-of-order nonces in orphan pool bounded by global MaxOrphanTxs and per-peer MaxOrphanTxsPerPeer [N-17].
	// Only this message says that every other check passed; other messages can quote fields of tx.
	if strings.HasPrefix(msg, core.TxRejectNoncePrefix) {
		if err := p.checkOrphanTxNonce(&tx); err != nil {
			core.LogWarn(core.LogCategoryMempool, "Rejected transaction %s from peer %s: %v", txHash, peerIP, err)
			return false
		}
		if err := p.checkOrphanTxPolicy(&tx); err != nil {
			core.LogWarn(core.LogCategoryMempool, "Rejected orphan transaction %s from peer %s: %v", txHash, peerIP, err)
			return false
		}
		p.orphanLock.Lock()
		if p.orphanTxInFlight == nil {
			p.orphanTxInFlight = make(map[string]int)
		}
		peerCount := 0
		for _, entry := range p.orphanTxs {
			if entry.PeerIP == peerIP {
				peerCount++
			}
		}
		if peerCount+p.orphanTxInFlight[peerIP] >= MaxOrphanTxsPerPeer {
			p.orphanLock.Unlock()
			core.LogWarn(core.LogCategoryMempool, "Rejected orphan transaction %s from peer %s: per-peer orphan limit (%d) reached", txHash, peerIP, MaxOrphanTxsPerPeer)
			return false
		}
		p.orphanTxInFlight[peerIP]++
		reserved := true
		p.orphanLock.Unlock()

		releaseInFlight := func() {
			if !reserved {
				return
			}
			reserved = false
			p.orphanLock.Lock()
			if p.orphanTxInFlight != nil {
				p.orphanTxInFlight[peerIP]--
				if p.orphanTxInFlight[peerIP] <= 0 {
					delete(p.orphanTxInFlight, peerIP)
				}
			}
			p.orphanLock.Unlock()
		}
		defer releaseInFlight()

		if tx.Verify() {
			now := time.Now()
			p.orphanLock.Lock()
			if reserved {
				reserved = false
				if p.orphanTxInFlight != nil {
					p.orphanTxInFlight[peerIP]--
					if p.orphanTxInFlight[peerIP] <= 0 {
						delete(p.orphanTxInFlight, peerIP)
					}
				}
			}
			if p.orphanTxs == nil {
				p.orphanTxs = make(map[string]*orphanTxEntry)
			}
			if _, already := p.orphanTxs[txHash]; already {
				p.orphanLock.Unlock()
				p.markTxSeen(seenKey)
				return true
			}

			peerCount = 0
			for _, entry := range p.orphanTxs {
				if entry.PeerIP == peerIP {
					peerCount++
				}
			}
			if peerCount >= MaxOrphanTxsPerPeer {
				p.orphanLock.Unlock()
				return false
			}

			if len(p.orphanTxs) >= MaxOrphanTxs {
				if victim, ok := fairEvictionVictim(p.orphanTxs, func(e *orphanTxEntry) (string, time.Time) {
					return e.PeerIP, e.AddedAt
				}); ok {
					p.dropOrphanTxLocked(victim)
				}
			}
			p.orphanTxs[txHash] = &orphanTxEntry{
				Tx:      tx,
				PeerIP:  peerIP,
				AddedAt: now,
			}
			// Marked under orphanLock, so a concurrent eviction of this entry cannot clear the
			// mark before it is set and leave a transaction seen that is no longer held.
			p.markTxSeen(seenKey)
			p.orphanLock.Unlock()
			// The predecessor may have been admitted, and its orphan scan finished, before this
			// transaction entered the pool.
			if p.Blockchain.GetPendingNonce(tx.Sender)+1 >= tx.Nonce {
				p.processOrphanTxs()
			}
			return true
		}
	}

	core.LogWarn(core.LogCategoryMempool, "Rejected transaction %s from peer %s: %s",
		txHash, peerIP, msg)
	return false
}

// HasOrphanTx checks if a transaction is in the orphan pool [N-17]
func (p *PeerServer) HasOrphanTx(txHash string) bool {
	p.orphanLock.Lock()
	defer p.orphanLock.Unlock()
	if p.orphanTxs == nil {
		return false
	}
	_, ok := p.orphanTxs[txHash]
	return ok
}

// dropOrphanTxLocked removes an orphan transaction this node gives up on and forgets it was seen,
// so a later relay can be accepted. The caller holds p.orphanLock; seenLock is a leaf lock and may
// be taken under it.
func (p *PeerServer) dropOrphanTxLocked(txHash string) {
	entry, ok := p.orphanTxs[txHash]
	if !ok {
		return
	}
	delete(p.orphanTxs, txHash)
	p.forgetTxSeen(entry.Tx.WitnessHashHex())
}

// pruneOrphanTxsLocked drops orphan transactions older than OrphanTxExpiry; the caller holds
// p.orphanLock.
func (p *PeerServer) pruneOrphanTxsLocked(now time.Time) {
	for h, entry := range p.orphanTxs {
		if now.Sub(entry.AddedAt) > OrphanTxExpiry {
			p.dropOrphanTxLocked(h)
		}
	}
}

// deferOrphanTxScan runs one orphan scan after delay. The caller has set p.orphanScanPending and
// released p.orphanLock; the flag is cleared before the scan, or at once if the server is stopping.
func (p *PeerServer) deferOrphanTxScan(delay time.Duration) {
	clearPending := func() {
		p.orphanLock.Lock()
		p.orphanScanPending = false
		p.orphanLock.Unlock()
	}
	quitCh := p.activeCycleQuitChan()
	if !p.goTracked(func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			clearPending()
			p.processOrphanTxs()
		case <-quitCh:
			clearPending()
		}
	}) {
		clearPending()
	}
}

// processOrphanTxs checks cached orphan transactions to see if any can now be added to mempool [N-17, T5]
func (p *PeerServer) processOrphanTxs() {
	p.processOrphanTxsWithDepth(0)
}

func (p *PeerServer) processOrphanTxsWithDepth(depth int) {
	if depth > 5 {
		return
	}
	p.orphanLock.Lock()
	if len(p.orphanTxs) == 0 {
		p.orphanLock.Unlock()
		return
	}
	now := time.Now()
	// Debounce top-level scans [T5]. Requests within the window share one deferred scan, so orphans
	// they unblock are not left waiting for an unrelated later admission.
	if since := now.Sub(p.lastOrphanScan); depth == 0 && since < orphanTxScanDebounce {
		alreadyPending := p.orphanScanPending
		p.orphanScanPending = true
		p.orphanLock.Unlock()
		if !alreadyPending {
			p.deferOrphanTxScan(orphanTxScanDebounce - since)
		}
		return
	}
	p.lastOrphanScan = now

	p.pruneOrphanTxsLocked(now)
	candidates := make([]core.Transaction, 0, len(p.orphanTxs))
	for _, entry := range p.orphanTxs {
		candidates = append(candidates, entry.Tx)
	}
	p.orphanLock.Unlock()

	// In nonce order, one pass promotes a whole run of consecutive transactions of a sender.
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Nonce < candidates[j].Nonce })

	promotedAny := false
	for _, tx := range candidates {
		// Transactions that are not next in line would only fail after a signature check.
		if p.Blockchain.GetPendingNonce(tx.Sender)+1 != tx.Nonce {
			if tx.Nonce <= p.Blockchain.GetAccountNonce(tx.Sender) {
				// Its nonce was confirmed by another transaction. The seen mark is kept.
				p.orphanLock.Lock()
				delete(p.orphanTxs, tx.HashHex())
				p.orphanLock.Unlock()
			}
			continue
		}
		success, _ := p.Blockchain.AddTransaction(tx)
		if success {
			p.orphanLock.Lock()
			delete(p.orphanTxs, tx.HashHex())
			p.orphanLock.Unlock()
			p.markTxSeen(tx.WitnessHashHex())
			go p.RelayTransaction(tx, "")
			core.LogInfo(core.LogCategoryMempool, "Orphan transaction promoted: %s", tx.HashHex())
			promotedAny = true
		}
	}

	if promotedAny {
		p.processOrphanTxsWithDepth(depth + 1)
	}
}

// GetBanScore returns the current misbehavior score for an IP
func (p *PeerServer) GetBanScore(ip string) int {
	p.banLock.RLock()
	defer p.banLock.RUnlock()
	return p.banScores[ip].score
}

// GetNetworkID returns the synchronized network protocol ID for this PeerServer instance [C-33].
// It reads netIDVal atomically as the single source of truth without acquiring locks,
// eliminating any recursive RLock deadlocks when callers already hold p.Lock.
func (p *PeerServer) GetNetworkID() string {
	if ptr := p.netIDVal.Load(); ptr != nil && *ptr != "" {
		return *ptr
	}
	// Fallback for uninitialized PeerServer structs (e.g. direct struct literals in unit tests)
	var fallback string
	if p.Blockchain != nil && p.Blockchain.GetNetworkID() != "" {
		fallback = p.Blockchain.GetNetworkID()
	} else {
		fallback = core.NetworkID()
	}
	canonical, _, err := parseNetworkID(fallback)
	if err == nil {
		fallback = canonical
	}
	p.netIDVal.CompareAndSwap(nil, &fallback)
	if ptr := p.netIDVal.Load(); ptr != nil && *ptr != "" {
		return *ptr
	}
	return fallback
}

// getNetworkIDLocked returns the network ID.
func (p *PeerServer) getNetworkIDLocked() string {
	return p.GetNetworkID()
}

// NewPeerServer initializes a new PeerServer with blockchain connection and peer persistence [P1-A]
func NewPeerServer(port string, bc *core.Blockchain, opts ...string) *PeerServer {
	var dataDir string
	var netID string
	if len(opts) > 0 {
		dataDir = opts[0]
	}
	if len(opts) > 1 {
		netID = opts[1]
	}
	if netID == "" {
		if bc != nil && bc.GetNetworkID() != "" {
			netID = bc.GetNetworkID()
		} else {
			netID = core.NetworkID()
		}
	}
	canonicalNetID, _, parseErr := parseNetworkID(netID)
	if parseErr != nil {
		canonicalNetID = netID // preserve original for error reporting
	}

	var path string
	var initErr error
	if parseErr != nil {
		initErr = parseErr
	} else {
		path, initErr = derivePeerStorePath(dataDir, canonicalNetID)
	}

	// Ensure persistent TLS identity is loaded or created for this data directory [T11]
	instTLS, tlsErr := EnsureNodeTLSConfig(dataDir)
	if tlsErr != nil && initErr == nil {
		initErr = fmt.Errorf("failed to initialize P2P TLS identity: %w", tlsErr)
	}

	ps := &PeerServer{
		Port:                port,
		DataDir:             dataDir,
		tlsConfig:           instTLS,
		peerStorePath:       path,
		peerStoreInitErr:    initErr,
		peerStoreCorrupted:  initErr != nil,
		Peers:               []string{},
		newPeers:            make(map[string]*PeerInfo),
		triedPeers:          make(map[string]*PeerInfo),
		Blockchain:          bc,
		MaxPeers:            MaxPeersDefault,
		subnetConns:         make(map[string]int),
		AllowPrivatePeers:   isPrivatePeersAllowedForNetwork(canonicalNetID),
		DHT:                 NewRoutingTable(":" + port),
		seenTxs:             make(map[string]time.Time),
		seenBlks:            make(map[string]time.Time),
		relayedTxs:          make(map[string]map[string]time.Time),
		syncingHosts:        make(map[string]bool),
		expectedChains:      make(map[string]time.Time),
		orphanBlocks:        make(map[string]*orphanBlockEntry),
		orphanTxs:           make(map[string]*orphanTxEntry),
		banScores:           make(map[string]banScoreEntry),
		bannedIPs:           make(map[string]time.Time),
		skewStrikes:         make(map[string][]time.Time),
		whitelistIPs:        make(map[string]struct{}),
		staticWhitelistIPs:  make(map[string]struct{}),
		rateTrackers:        make(map[string]*peerRateTracker),
		pendingTOFU:         make(map[string]*pendingPin),
		failedPins:          make(map[string]string),
		tofuPins:            make(map[string]string),
		quitChan:            make(chan struct{}),
		outboundSessions:    make(map[string]*outboundPeerSession),
		inflightDials:       make(map[string]*inflightPeerDial),
		seedAddrs:           make(map[string]struct{}),
		seedHostToIPs:       make(map[string][]string),
		seedIPToHosts:       make(map[string][]string),
		activeInboundConns:  make(map[net.Conn]string),
		inboundFingerprints: make(map[string]struct{}),
		pushSessions:        make(map[string]*pushBufferSession),
	}
	ps.netIDVal.Store(&canonicalNetID)
	ps.loadPeers()
	ps.loadWhitelist()
	ps.loadBans()

	// Seed DHT routing table with known peers
	for _, p := range ps.Peers {
		ps.DHT.Update(p)
	}

	return ps
}

// GetState returns the current lifecycle state of the server [P1-A Lifecycle Hardening].
func (p *PeerServer) GetState() ServerLifecycleState {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()
	return p.state
}

// StopWithTimeout initiates graceful teardown of the P2P networking cycle and waits
// up to timeout for all cycle workers, connections, and loops to fully drain [FIX-01, v1.0.6].
// Returns stopped=true if all workers cleanly drained and the cycle completed,
// or stopped=false if the operation timed out.
func (p *PeerServer) StopWithTimeout(timeout time.Duration) bool {
	if p == nil {
		return true
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	p.lifecycleLock.Lock()
	if p.state == ServerStateStopped {
		p.lifecycleLock.Unlock()
		return true // Idempotent: already stopped
	}

	cycle := p.activeCycle
	if cycle == nil {
		p.state = ServerStateStopped
		p.serverStarted = false
		p.lifecycleLock.Unlock()
		return true
	}

	if p.state == ServerStateStopping {
		// Another caller is already stopping this cycle.
		// Requirement 1.3: Wait for the same shutdown completion; do NOT return prematurely.
		doneChan := cycle.doneChan
		p.lifecycleLock.Unlock()

		select {
		case <-doneChan:
			return true
		case <-time.After(timeout):
			fmt.Printf("[P2P] Concurrent Stop timed out waiting for cycle %d shutdown\n", cycle.id)
			return false
		}
	}

	p.state = ServerStateStopping
	p.serverStarted = false
	doneChan := cycle.doneChan
	p.lifecycleLock.Unlock()

	if serverStoppingHook != nil {
		serverStoppingHook()
	}

	// Trigger cycle cancellation
	cycle.cancelOnce.Do(func() {
		close(cycle.quitChan)
	})

	// Close listener immediately so Accept unblocks
	p.stopLock.Lock()
	if p.listener != nil {
		_ = p.listener.Close()
		p.listener = nil
	}
	p.stopLock.Unlock()

	// Close all active connections to unblock in-flight HandleConnection readers
	cycle.connsMu.Lock()
	for c := range cycle.activeConns {
		_ = c.Close()
	}
	cycle.connsMu.Unlock()

	p.closeOutboundSessions(cycle)

	// Wait for StartServer accept loop, workers, and teardown to complete
	select {
	case <-doneChan:
		// Clean shutdown completed; state is safely ServerStateStopped.
		return true
	case <-time.After(timeout):
		// Requirement 1.4: Do NOT change state to STOPPED just because timeout expired.
		// Keep state as ServerStateStopping and report timeout clearly.
		fmt.Printf("[P2P] Stop timed out waiting for cycle %d workers to drain\n", cycle.id)
		return false
	}
}

// Stop gracefully closes the listener, aborts active connections, waits for server goroutines,
// and terminates background tasks with default 5-second timeout [T-06, P1-A, v1.0.6].
func (p *PeerServer) Stop() {
	if p.StopWithTimeout(5 * time.Second) {
		p.banPersistWg.Wait()
	}
}

var (
	mainnetRateLimitWarnOnce sync.Once
)

// isRateLimitDisabled returns true only if ARMX_DISABLE_RATE_LIMIT is set AND active profile is not Mainnet [F2-HARDENING]
func (p *PeerServer) isRateLimitDisabled() bool {
	if os.Getenv("ARMX_DISABLE_RATE_LIMIT") != "1" {
		return false
	}
	canon, _, err := parseNetworkID(p.GetNetworkID())
	if err == nil && canon == "ARMX-MAINNET-1" {
		mainnetRateLimitWarnOnce.Do(func() {
			fmt.Println("[P2P] [!] WARNING: ARMX_DISABLE_RATE_LIMIT is ignored on Mainnet profile. Rate limiting remains strictly enforced.")
		})
		return false
	}
	return true
}

func (p *PeerServer) isIPActivelyBannedLocked(ip string, now time.Time) bool {
	if p.bannedIPs == nil {
		return false
	}
	exp, ok := p.bannedIPs[ip]
	return ok && now.Before(exp)
}

// pruneRateTrackersLocked sweeps idle non-banned rateTrackers and, when more than targetMax remain,
// evicts the least recently active down to batchEvictionTarget(targetMax). The caller holds p.banLock.
func (p *PeerServer) pruneRateTrackersLocked(now time.Time, targetMax int) {
	if len(p.rateTrackers) == 0 {
		return
	}
	for ip, tr := range p.rateTrackers {
		if p.isIPActivelyBannedLocked(ip, now) {
			continue
		}
		if tr == nil || now.Sub(tr.lastActive()) >= rateTrackerIdleTTL {
			delete(p.rateTrackers, ip)
		}
	}
	if targetMax < 0 || len(p.rateTrackers) <= targetMax {
		return
	}
	type trackerAge struct {
		ip     string
		active time.Time
	}
	nonBanned := make([]trackerAge, 0, len(p.rateTrackers))
	banned := make([]trackerAge, 0)
	for ip, tr := range p.rateTrackers {
		item := trackerAge{ip: ip, active: tr.lastActive()}
		if p.isIPActivelyBannedLocked(ip, now) {
			banned = append(banned, item)
		} else {
			nonBanned = append(nonBanned, item)
		}
	}
	sortByAge := func(list []trackerAge) {
		sort.Slice(list, func(i, j int) bool {
			if !list[i].active.Equal(list[j].active) {
				return list[i].active.Before(list[j].active)
			}
			return list[i].ip < list[j].ip
		})
	}
	keep := batchEvictionTarget(targetMax)
	sortByAge(nonBanned)
	for i := 0; i < len(nonBanned) && len(p.rateTrackers) > keep; i++ {
		delete(p.rateTrackers, nonBanned[i].ip)
	}
	if len(p.rateTrackers) > targetMax && len(banned) > 0 {
		sortByAge(banned)
		for i := 0; i < len(banned) && len(p.rateTrackers) > keep; i++ {
			delete(p.rateTrackers, banned[i].ip)
		}
	}
}

// pruneBanScoresLocked removes the expired scores of IPs that are not banned and, when more than
// maxBanScores remain, evicts the lowest down to batchEvictionTarget(maxBanScores). A score lives on
// its own clock, not on that of rateTrackers: malformed or foreign messages add score without ever
// creating a tracker. The caller holds p.banLock.
func (p *PeerServer) pruneBanScoresLocked(now time.Time) {
	for ip, entry := range p.banScores {
		if entry.expired(now) && !p.isIPActivelyBannedLocked(ip, now) {
			delete(p.banScores, ip)
		}
	}
	if len(p.banScores) <= maxBanScores {
		return
	}
	type scoreEntry struct {
		ip string
		banScoreEntry
	}
	candidates := make([]scoreEntry, 0, len(p.banScores))
	for ip, entry := range p.banScores {
		if p.isIPActivelyBannedLocked(ip, now) {
			continue
		}
		candidates = append(candidates, scoreEntry{ip, entry})
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.score != b.score {
			return a.score < b.score
		}
		if !a.updated.Equal(b.updated) {
			return a.updated.Before(b.updated)
		}
		return a.ip < b.ip
	})
	keep := batchEvictionTarget(maxBanScores)
	for i := 0; i < len(candidates) && len(p.banScores) > keep; i++ {
		delete(p.banScores, candidates[i].ip)
	}
}

// AddBanScore increments the misbehavior score of an IP and bans it for DefaultBanDuration once the
// score reaches banScoreThreshold [N-15]
func (p *PeerServer) AddBanScore(ip string, score int) {
	if p.isRateLimitDisabled() || p.isWhitelisted(ip) {
		return
	}
	p.banLock.Lock()
	defer p.banLock.Unlock()
	p.addBanScoreLocked(ip, score, time.Now())
}

// pruneSkewStrikesLocked drops expired clock skew strikes and caps the map size.
// The caller holds p.banLock.
func (p *PeerServer) pruneSkewStrikesLocked(now time.Time) {
	cutoff := now.Add(-skewStrikeWindow)
	latest := make(map[string]time.Time, len(p.skewStrikes))
	for ip, strikes := range p.skewStrikes {
		active := strikes[:0]
		var newest time.Time
		for _, ts := range strikes {
			if ts.After(cutoff) {
				active = append(active, ts)
				if ts.After(newest) {
					newest = ts
				}
			}
		}
		if len(active) == 0 {
			delete(p.skewStrikes, ip)
		} else {
			p.skewStrikes[ip] = active
			latest[ip] = newest
		}
	}
	if len(p.skewStrikes) > maxSkewStrikes {
		evictOldestTimeMapEntries(latest, batchEvictionTarget(maxSkewStrikes))
		for ip := range p.skewStrikes {
			if _, keep := latest[ip]; !keep {
				delete(p.skewStrikes, ip)
			}
		}
	}
}

// recordClockSkewViolation records a Tier 2 clock skew infraction (31s - 600s) [F-04].
// If a peer sends >= 3 blocks exceeding local clock by 31-600s within a 10-minute rolling window,
// a small misbehavior score (+2) is assessed without placing the block in the negative cache.
func (p *PeerServer) recordClockSkewViolation(ip string) {
	if p.isRateLimitDisabled() || p.isWhitelisted(ip) {
		return
	}
	p.banLock.Lock()
	defer p.banLock.Unlock()
	if p.skewStrikes == nil {
		p.skewStrikes = make(map[string][]time.Time)
	}
	now := time.Now()
	if _, known := p.skewStrikes[ip]; !known && len(p.skewStrikes) >= maxSkewStrikes {
		p.pruneSkewStrikesLocked(now)
	}
	cutoff := now.Add(-skewStrikeWindow)
	var active []time.Time
	for _, t := range p.skewStrikes[ip] {
		if t.After(cutoff) {
			active = append(active, t)
		}
	}
	active = append(active, now)
	p.skewStrikes[ip] = active
	if len(active) >= 3 {
		p.addBanScoreLocked(ip, 2, now)
	}
}

// handleIncomingBlockRejection penalises the sender and caches calcHash as invalid only when the
// failure belongs to the header hash. A copy whose header is a valid, worked successor of the tip
// but whose content the header does not commit to (core.ErrMutatedBlock) says nothing about
// calcHash, since another copy with the same header may be valid; it is dropped without caching
// the hash or adding ban score, so peers relaying the valid copy are not penalised. Copies whose
// header is invalid on its own are junk and keep the normal penalty, but when the header is only
// too far in the future the hash is not cached, because the block may become valid with time.
//
// b was validated as the successor of the tip. If the tip moved meanwhile, for example because the
// same block arrived through a sync, the failure is a race and nobody is penalised.
func (p *PeerServer) handleIncomingBlockRejection(remoteIP string, b *core.Block, calcHash string, err error) {
	if core.IsLocalStorageError(err) {
		core.LogError(core.LogCategoryValidation, "Local storage failure applying block #%d from %s (no peer penalty): %v", b.Index, remoteIP, err)
		return
	}
	if p.tipMovedFrom(b.PrevHash) {
		debugLogf("[P2P] Dropped block #%d from %s without penalty: the tip moved during validation: %v", b.Index, remoteIP, err)
		return
	}
	if bindErr := core.CheckHeaderBinding(b, calcHash, p.Blockchain.GetNetworkID()); bindErr != nil {
		if p.Blockchain.HeaderExtendsTipWithWork(b, calcHash) {
			debugLogf("[P2P] Dropped altered copy of block #%d from %s without penalty: %v (validation: %v)", b.Index, remoteIP, bindErr, err)
			return
		}
		if b.Timestamp > time.Now().Unix()+core.MaxFutureTimestampSeconds(b.Index) {
			calcHash = ""
		}
	}
	p.handleBlockValidationError(remoteIP, calcHash, err)
}

// boundBlockHash returns b's header hash when every field validation reads is committed to by
// it, and "" otherwise, so callers only cache a hash as invalid when the failure belongs to it.
func (p *PeerServer) boundBlockHash(b *core.Block) string {
	if p.Blockchain == nil {
		return ""
	}
	calcHash, err := b.CalculateHashWithError()
	if err != nil {
		return ""
	}
	if core.CheckHeaderBinding(b, calcHash, p.Blockchain.GetNetworkID()) != nil {
		return ""
	}
	return calcHash
}

// handleBlockValidationError applies the unified 3-tier future-timestamp policy when
// rejecting incoming blocks or candidate forks, falling back to +20 ban score for other errors.
func (p *PeerServer) handleBlockValidationError(remoteIP, blockHash string, err error) {
	if core.IsLocalStorageError(err) {
		core.LogError(core.LogCategoryValidation, "Local storage failure from %s (no peer penalty): %v", remoteIP, err)
		return
	}
	if core.IsFutureTimestampError(err) {
		skew := core.GetFutureTimestampSkew(err)
		if skew > 600 {
			p.AddBanScore(remoteIP, 10)
			if blockHash != "" {
				p.markBlockNegative(blockHash)
			}
		} else if skew > 30 {
			p.recordClockSkewViolation(remoteIP)
		}
		return
	}
	p.AddBanScore(remoteIP, 20)
	if blockHash != "" {
		p.markBlockNegative(blockHash)
	}
}

// IsBanned checks if an IP is currently banned [N-15]
func (p *PeerServer) IsBanned(ip string) bool {
	if p.isRateLimitDisabled() || p.isWhitelisted(ip) {
		return false
	}
	p.banLock.RLock()
	defer p.banLock.RUnlock()
	if p.bannedIPs == nil {
		return false
	}
	exp, exists := p.bannedIPs[ip]
	if !exists {
		return false
	}
	if time.Now().Before(exp) {
		return true
	}
	return false
}

// AllowMessage charges one message to the token buckets of ip. NEW_TX, NEW_BLOCK, GET_BLOCK_RANGE,
// GET_FORKPOINT and GET_MEMPOOL have their own bucket; every other type shares a general one (burst
// 30, 20 msgs/s) [N-15]
func (p *PeerServer) AllowMessage(ip string, msgType string) bool {
	if p.isRateLimitDisabled() || p.isWhitelisted(ip) {
		return true
	}
	p.banLock.Lock()
	defer p.banLock.Unlock()

	now := time.Now()
	if p.bannedIPs != nil {
		if exp, exists := p.bannedIPs[ip]; exists && now.Before(exp) {
			return false
		}
	}

	if p.rateTrackers == nil {
		p.rateTrackers = make(map[string]*peerRateTracker)
	}
	tracker, exists := p.rateTrackers[ip]
	if !exists {
		if len(p.rateTrackers) >= maxRateTrackers {
			p.pruneRateTrackersLocked(now, maxRateTrackers-1)
		}
		burst := p.BlockRangeBurst
		if burst <= 0 {
			burst = 120.0
		}
		tracker = &peerRateTracker{
			tokens:               30,
			lastRefill:           now,
			blockTokens:          200,
			lastBlockRefill:      now,
			blockRangeTokens:     burst,
			lastBlockRangeRefill: now,
			forkpointTokens:      30,
			lastForkpointRefill:  now,
			mempoolTokens:        6.0,
			lastMempoolRefill:    now,
		}
		p.rateTrackers[ip] = tracker
	}

	if msgType == "NEW_TX" {
		return p.allowNewTxLocked(ip, tracker, now)
	}

	// Dedicated token bucket for NEW_BLOCK messages during block sync [T1]
	// Allows burst 200 and sustained refill of 80 blocks/sec so honest sync is not throttled
	if msgType == "NEW_BLOCK" {
		elapsed := now.Sub(tracker.lastBlockRefill).Seconds()
		if elapsed > 0 {
			tracker.blockTokens += elapsed * 80.0
			if tracker.blockTokens > 200.0 {
				tracker.blockTokens = 200.0
			}
			tracker.lastBlockRefill = now
		}
		if tracker.blockTokens < 1.0 {
			p.addBanScoreLocked(ip, 5, now)
			return false
		}
		tracker.blockTokens -= 1.0
		return true
	}

	// Dedicated token bucket for GET_BLOCK_RANGE during continuous synchronization
	// Allows burst up to 120 chunks (30,000 blocks) and sustained refill of 20 chunks/sec (5,000 blocks/sec)
	if msgType == "GET_BLOCK_RANGE" {
		burst := p.BlockRangeBurst
		if burst <= 0 {
			burst = 120.0
		}
		refillRate := p.BlockRangeRefillRate
		if refillRate <= 0 {
			refillRate = 20.0
		}
		elapsed := now.Sub(tracker.lastBlockRangeRefill).Seconds()
		if elapsed > 0 {
			tracker.blockRangeTokens += elapsed * refillRate
			if tracker.blockRangeTokens > burst {
				tracker.blockRangeTokens = burst
			}
			tracker.lastBlockRangeRefill = now
		}
		if tracker.blockRangeTokens < 1.0 {
			// Throttle excess requests gracefully without penalizing honest synchronization peers
			return false
		}
		tracker.blockRangeTokens -= 1.0
		return true
	} else if msgType == "GET_FORKPOINT" {
		elapsed := now.Sub(tracker.lastForkpointRefill).Seconds()
		if elapsed > 0 {
			tracker.forkpointTokens += elapsed * 5.0
			if tracker.forkpointTokens > 30.0 {
				tracker.forkpointTokens = 30.0
			}
			tracker.lastForkpointRefill = now
		}
		if tracker.forkpointTokens < 1.0 {
			return false
		}
		tracker.forkpointTokens -= 1.0
		return true
	} else if msgType == "GET_MEMPOOL" {
		// Shared-NAT-friendly per-IP aggregate bucket: burst 6, refill 1/8s (7.5 req/min)
		// comfortably allows 3 honest nodes behind 1 NAT IP polling every 30s without ban score penalty.
		if tracker.lastMempoolRefill.IsZero() {
			tracker.mempoolTokens = 6.0
			tracker.lastMempoolRefill = now
		} else if elapsed := now.Sub(tracker.lastMempoolRefill).Seconds(); elapsed > 0 {
			tracker.mempoolTokens += elapsed * (1.0 / 8.0)
			if tracker.mempoolTokens > 6.0 {
				tracker.mempoolTokens = 6.0
			}
			tracker.lastMempoolRefill = now
		}
		if tracker.mempoolTokens < 1.0 {
			return false
		}
		tracker.mempoolTokens -= 1.0
		return true
	}

	// Refill token bucket: 20 tokens per second up to 30 burst for general messages
	elapsed := now.Sub(tracker.lastRefill).Seconds()
	tracker.tokens += elapsed * 20.0
	if tracker.tokens > 30.0 {
		tracker.tokens = 30.0
	}
	tracker.lastRefill = now

	if tracker.tokens < 1.0 {
		// Rate limited on global packet rate
		p.addBanScoreLocked(ip, 5, now)
		return false
	}
	tracker.tokens -= 1.0

	return true
}

// rebuildPeersListLocked synchronizes p.Peers (display addresses) and p.dialablePeers (canonical ip:port)
// with tried and new peer tables, strictly deduplicating peer identities and separating dial endpoints from display labels [v1.0.6].
func (p *PeerServer) rebuildPeersListLocked() {
	var list []string
	var dialable []string
	seen := make(map[string]struct{})
	seenDisplay := make(map[string]struct{})
	seenDialable := make(map[string]struct{})

	for addr, info := range p.triedPeers {
		fp := ""
		if info != nil {
			fp = info.CertFingerprint
		}
		canonID := p.getCanonicalPeerID(addr, fp)
		if _, exists := seen[canonID]; !exists {
			seen[canonID] = struct{}{}
			displayAddr := p.getDisplayAddress(addr)
			if _, taken := seenDisplay[displayAddr]; taken {
				displayAddr = normalizePeerEndpoint(addr)
			}
			seenDisplay[displayAddr] = struct{}{}
			list = append(list, displayAddr)

			dialAddr := p.getDialableAddress(addr)
			if dialAddr != "" {
				if _, taken := seenDialable[dialAddr]; !taken {
					seenDialable[dialAddr] = struct{}{}
					dialable = append(dialable, dialAddr)
				}
			}
		}
	}

	for addr, info := range p.newPeers {
		fp := ""
		if info != nil {
			fp = info.CertFingerprint
		}
		canonID := p.getCanonicalPeerID(addr, fp)
		if _, exists := seen[canonID]; !exists {
			seen[canonID] = struct{}{}
			displayAddr := p.getDisplayAddress(addr)
			if _, taken := seenDisplay[displayAddr]; taken {
				displayAddr = normalizePeerEndpoint(addr)
			}
			seenDisplay[displayAddr] = struct{}{}
			list = append(list, displayAddr)

			dialAddr := p.getDialableAddress(addr)
			if dialAddr != "" {
				if _, taken := seenDialable[dialAddr]; !taken {
					seenDialable[dialAddr] = struct{}{}
					dialable = append(dialable, dialAddr)
				}
			}
		}
	}

	p.Peers = list
	p.dialablePeers = dialable
}

// IsNewPeer checks if address is in untried peer table [N-16]
func (p *PeerServer) IsNewPeer(addr string) bool {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	if p.newPeers == nil {
		return false
	}
	_, ok := p.newPeers[addr]
	return ok
}

// IsTriedPeer checks if address is in verified tried peer table [N-16]
func (p *PeerServer) IsTriedPeer(addr string) bool {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	if p.triedPeers == nil {
		return false
	}
	_, ok := p.triedPeers[addr]
	return ok
}

// HasPeer checks if address is in either tried or new tables [N-16]
func (p *PeerServer) HasPeer(addr string) bool {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	if p.triedPeers != nil {
		if _, ok := p.triedPeers[addr]; ok {
			return true
		}
	}
	if p.newPeers != nil {
		if _, ok := p.newPeers[addr]; ok {
			return true
		}
	}
	return false
}

// recordTOFUPinLocked stores a peer's TOFU fingerprint in the persistent pin table without
// displacing existing entries. Caller holds p.Lock.Lock().
func (p *PeerServer) recordTOFUPinLocked(addr, fp string) {
	key := normalizePeerEndpoint(addr)
	if key == "" {
		key = strings.TrimSpace(addr)
	}
	val := strings.ToLower(strings.TrimSpace(fp))
	if key == "" || val == "" {
		return
	}
	if p.tofuPins == nil {
		p.tofuPins = make(map[string]string)
	}
	if _, exists := p.tofuPins[key]; !exists && len(p.tofuPins) >= maxTOFUPins {
		return
	}
	p.tofuPins[key] = val
}

// lookupTOFUPinLocked returns the normalized lowercase TOFU fingerprint for addr, checking
// tofuPins first and falling back to triedPeers/newPeers. Caller holds p.Lock.RLock() or Lock().
func (p *PeerServer) lookupTOFUPinLocked(addr string) string {
	norm := normalizePeerEndpoint(addr)
	if norm == "" {
		norm = strings.TrimSpace(addr)
	}
	if p.tofuPins != nil {
		if fp := strings.ToLower(strings.TrimSpace(p.tofuPins[norm])); fp != "" {
			return fp
		}
		if addr != norm {
			if fp := strings.ToLower(strings.TrimSpace(p.tofuPins[addr])); fp != "" {
				return fp
			}
		}
	}
	for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
		if table == nil {
			continue
		}
		for _, key := range []string{norm, addr} {
			if key == "" {
				continue
			}
			if info := table[key]; info != nil {
				if fp := strings.ToLower(strings.TrimSpace(info.CertFingerprint)); fp != "" {
					return fp
				}
			}
		}
	}
	return ""
}

// flushDirtyPeers persists any deferred peer metadata updates to disk.
func (p *PeerServer) flushDirtyPeers() {
	if p == nil {
		return
	}
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()
	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()
	if !p.peerStoreDirty {
		return
	}
	if err := p.savePeersLocked(); err != nil {
		debugLogf("[P2P] Failed to flush deferred peer store updates: %v", err)
	}
}

// flushDirtyPeersIfDue persists deferred peer metadata updates once peerSuccessPersistInterval has elapsed.
func (p *PeerServer) flushDirtyPeersIfDue(now time.Time) {
	if p == nil {
		return
	}
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()
	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()
	if !p.peerStoreDirty {
		return
	}
	if !p.lastPeerStoreSave.IsZero() && now.Sub(p.lastPeerStoreSave) < peerSuccessPersistInterval {
		return
	}
	if err := p.savePeersLocked(); err != nil {
		debugLogf("[P2P] Failed to flush deferred peer store updates: %v", err)
	}
}

// RecordPeerSuccess promotes peer from new to tried table upon valid handshake and persists to disk [N-16, F-01].
// Metadata-only refreshes (LastSeen/Height) for an already-persisted tried peer are throttled to
// peerSuccessPersistInterval to avoid excessive fsync storms.
func (p *PeerServer) RecordPeerSuccess(addr string, height int, networkID string) error {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()

	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()

	p.Lock.Lock()

	// Capture snapshot of previous in-memory state for rollback on persistence failure.
	// Uses deep value copies so rollback snapshot is strictly immutable and cannot be mutated by other operations.
	var oldTriedCopy *PeerInfo
	if p.triedPeers != nil {
		if pi, ok := p.triedPeers[addr]; ok && pi != nil {
			cp := *pi
			oldTriedCopy = &cp
		}
	}
	var oldNewCopy *PeerInfo
	if p.newPeers != nil {
		if pi, ok := p.newPeers[addr]; ok && pi != nil {
			cp := *pi
			oldNewCopy = &cp
		}
	}
	normAddr := normalizePeerEndpoint(addr)
	if normAddr == "" {
		normAddr = strings.TrimSpace(addr)
	}
	oldPin, hadOldPin := p.tofuPins[normAddr]

	// F-01: Preserve existing pinned certificate fingerprint and SeedHost if already recorded in tried, new, or tofuPins
	existingFP := ""
	existingSeedHost := ""
	if oldTriedCopy != nil {
		existingFP = oldTriedCopy.CertFingerprint
		existingSeedHost = oldTriedCopy.SeedHost
	}
	if existingFP == "" && oldNewCopy != nil {
		existingFP = oldNewCopy.CertFingerprint
	}
	if existingFP == "" {
		existingFP = p.lookupTOFUPinLocked(addr)
	}
	if existingSeedHost == "" && oldNewCopy != nil {
		existingSeedHost = oldNewCopy.SeedHost
	}

	if !p.admitAddressLocked(addr, true) {
		// The peer works, but the address book has no room for it.
		p.Lock.Unlock()
		return nil
	}
	if p.newPeers != nil {
		delete(p.newPeers, addr)
	}
	if p.triedPeers == nil {
		p.triedPeers = make(map[string]*PeerInfo)
	}
	if existingFP != "" {
		p.recordTOFUPinLocked(addr, existingFP)
	}
	p.triedPeers[addr] = &PeerInfo{
		Address:         addr,
		SeedHost:        existingSeedHost,
		LastSeen:        time.Now(),
		Failures:        0,
		Height:          height,
		NetworkID:       networkID,
		CertFingerprint: existingFP, // Preserve TOFU pinned identity
	}
	p.rebuildPeersListLocked()
	p.Lock.Unlock()

	needsImmediateSave := oldTriedCopy == nil ||
		oldNewCopy != nil ||
		oldTriedCopy.Failures > 0 ||
		oldTriedCopy.NetworkID != networkID ||
		oldTriedCopy.CertFingerprint != existingFP ||
		oldTriedCopy.SeedHost != existingSeedHost

	if !needsImmediateSave && !p.lastPeerStoreSave.IsZero() && time.Since(p.lastPeerStoreSave) < peerSuccessPersistInterval {
		p.peerStoreDirty = true
		p.clearPeerUnreachable(addr)
		return nil
	}

	if err := p.savePeersLocked(); err != nil {
		// Roll back in-memory state so persistence failure does not leave inconsistent state.
		// Restores deep-copied snapshot under p.Lock while still holding savePeersLock.
		p.Lock.Lock()
		if oldTriedCopy != nil {
			p.triedPeers[addr] = oldTriedCopy
		} else {
			delete(p.triedPeers, addr)
		}
		if oldNewCopy != nil {
			if p.newPeers == nil {
				p.newPeers = make(map[string]*PeerInfo)
			}
			p.newPeers[addr] = oldNewCopy
		} else {
			delete(p.newPeers, addr)
		}
		if hadOldPin {
			if p.tofuPins == nil {
				p.tofuPins = make(map[string]string)
			}
			p.tofuPins[normAddr] = oldPin
		} else if p.tofuPins != nil {
			delete(p.tofuPins, normAddr)
		}
		p.rebuildPeersListLocked()
		p.Lock.Unlock()
		return fmt.Errorf("failed to persist peer store on peer success for %s: %w", addr, err)
	}

	p.clearPeerUnreachable(addr)
	return nil
}

// RecordPeerFailure increments failure counter and evicts dead peers after MaxPeerFailures [N-16]
func (p *PeerServer) RecordPeerFailure(addr string) error {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()

	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()

	p.Lock.Lock()
	var info *PeerInfo
	inTried := false
	if p.triedPeers != nil {
		if pi, ok := p.triedPeers[addr]; ok {
			info = pi
			inTried = true
		}
	}
	if info == nil && p.newPeers != nil {
		if pi, ok := p.newPeers[addr]; ok {
			info = pi
		}
	}
	if info == nil {
		p.Lock.Unlock()
		return nil
	}

	// Capture deep-copy snapshot in case failure eviction/persistence fails
	var oldTriedCopy *PeerInfo
	if inTried && info != nil {
		cp := *info
		oldTriedCopy = &cp
	}
	var oldNewCopy *PeerInfo
	if !inTried && info != nil {
		cp := *info
		oldNewCopy = &cp
	}
	normAddr := normalizePeerEndpoint(addr)
	if normAddr == "" {
		normAddr = strings.TrimSpace(addr)
	}
	oldPin, hadOldPin := p.tofuPins[normAddr]

	info.Failures++
	isSeed := p.isSeedPeer(addr)
	if info.Failures >= MaxPeerFailures && isSeed {
		// Seeds are the node's only way back after an outage: keep them in the address book.
		info.Failures = MaxPeerFailures - 1
	}

	timeSinceLastSeen := time.Since(info.LastSeen)
	isUnresponsive2h := !isSeed && !info.LastSeen.IsZero() && timeSinceLastSeen >= MaxPeerInactivityDuration
	unverifiedFailed := !isSeed && info.LastSeen.IsZero() && info.Failures >= 2

	evicted := false
	if !isSeed && (info.Failures >= MaxPeerFailures || isUnresponsive2h || unverifiedFailed) {
		// Preserve TOFU pin across liveness eviction so a transient outage cannot clear identity pins.
		if info.CertFingerprint != "" {
			p.recordTOFUPinLocked(addr, info.CertFingerprint)
		}
		// Evict dead or long-unresponsive peer [N-16, v1.0.10]
		if inTried {
			delete(p.triedPeers, addr)
		} else {
			delete(p.newPeers, addr)
		}
		p.rebuildPeersListLocked()
		evicted = true
	}
	p.Lock.Unlock()

	if evicted {
		if err := p.savePeersLocked(); err != nil {
			// Roll back eviction on persistence failure so memory matches disk
			p.Lock.Lock()
			if inTried && oldTriedCopy != nil {
				if p.triedPeers == nil {
					p.triedPeers = make(map[string]*PeerInfo)
				}
				p.triedPeers[addr] = oldTriedCopy
			} else if !inTried && oldNewCopy != nil {
				if p.newPeers == nil {
					p.newPeers = make(map[string]*PeerInfo)
				}
				p.newPeers[addr] = oldNewCopy
			}
			if hadOldPin {
				if p.tofuPins == nil {
					p.tofuPins = make(map[string]string)
				}
				p.tofuPins[normAddr] = oldPin
			} else if p.tofuPins != nil {
				delete(p.tofuPins, normAddr)
			}
			p.rebuildPeersListLocked()
			p.Lock.Unlock()
			return fmt.Errorf("failed to persist peer store on peer eviction for %s: %w", addr, err)
		}
		p.markPeerUnreachable(addr, EvictedPeerCooldown)
		if sess := p.getExistingOutboundSession(addr); sess != nil {
			p.dropOutboundSession(addr, sess)
		}
		if p.DHT != nil {
			p.DHT.Remove(addr)
		}
	}
	return nil
}

// PruneStalePeers scans and removes non-seed public peers that have failed and remained unresponsive for >= 2 hours [v1.0.10]
func (p *PeerServer) PruneStalePeers() (int, error) {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()

	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()

	p.Lock.Lock()
	var toEvict []string
	now := time.Now()

	for addr, info := range p.triedPeers {
		if p.isSeedPeer(addr) {
			continue
		}
		if info != nil && info.Failures > 0 {
			if info.LastSeen.IsZero() || now.Sub(info.LastSeen) >= MaxPeerInactivityDuration {
				toEvict = append(toEvict, addr)
			}
		}
	}
	for addr, info := range p.newPeers {
		if p.isSeedPeer(addr) {
			continue
		}
		if info != nil && info.Failures > 0 {
			if info.LastSeen.IsZero() || now.Sub(info.LastSeen) >= MaxPeerInactivityDuration {
				toEvict = append(toEvict, addr)
			}
		}
	}

	if len(toEvict) == 0 {
		p.Lock.Unlock()
		if p.DHT != nil {
			p.DHT.PruneStale(MaxPeerInactivityDuration)
		}
		return 0, nil
	}

	oldTried := make(map[string]*PeerInfo, len(toEvict))
	oldNew := make(map[string]*PeerInfo, len(toEvict))
	oldPins := make(map[string]struct {
		val    string
		exists bool
	}, len(toEvict))
	for _, addr := range toEvict {
		normAddr := normalizePeerEndpoint(addr)
		if normAddr == "" {
			normAddr = strings.TrimSpace(addr)
		}
		if _, seen := oldPins[normAddr]; !seen {
			val, exists := p.tofuPins[normAddr]
			oldPins[normAddr] = struct {
				val    string
				exists bool
			}{val: val, exists: exists}
		}
		if info := p.triedPeers[addr]; info != nil {
			cp := *info
			oldTried[addr] = &cp
			if info.CertFingerprint != "" {
				p.recordTOFUPinLocked(addr, info.CertFingerprint)
			}
		}
		if info := p.newPeers[addr]; info != nil {
			cp := *info
			oldNew[addr] = &cp
			if info.CertFingerprint != "" {
				p.recordTOFUPinLocked(addr, info.CertFingerprint)
			}
		}
		delete(p.triedPeers, addr)
		delete(p.newPeers, addr)
	}
	p.rebuildPeersListLocked()
	p.Lock.Unlock()

	if err := p.savePeersLocked(); err != nil {
		p.Lock.Lock()
		for addr, info := range oldTried {
			if p.triedPeers == nil {
				p.triedPeers = make(map[string]*PeerInfo)
			}
			p.triedPeers[addr] = info
		}
		for addr, info := range oldNew {
			if p.newPeers == nil {
				p.newPeers = make(map[string]*PeerInfo)
			}
			p.newPeers[addr] = info
		}
		for normAddr, prev := range oldPins {
			if prev.exists {
				p.tofuPins[normAddr] = prev.val
			} else if p.tofuPins != nil {
				delete(p.tofuPins, normAddr)
			}
		}
		p.rebuildPeersListLocked()
		p.Lock.Unlock()
		return 0, err
	}

	for _, addr := range toEvict {
		p.markPeerUnreachable(addr, EvictedPeerCooldown)
		if sess := p.getExistingOutboundSession(addr); sess != nil {
			p.dropOutboundSession(addr, sess)
		}
		if p.DHT != nil {
			p.DHT.Remove(addr)
		}
	}

	if p.DHT != nil {
		p.DHT.PruneStale(MaxPeerInactivityDuration)
	}

	core.LogInfo(core.LogCategoryDiscovery, "Pruned %d stale public peer(s) unresponsive for >= %v", len(toEvict), MaxPeerInactivityDuration)
	return len(toEvict), nil
}

// VersionedPeerStore represents the on-disk peer storage format [Phase 5]
type VersionedPeerStore struct {
	Version             int               `json:"version"`
	NetworkID           string            `json:"network_id"`
	Peers               []*PeerInfo       `json:"peers"`
	InboundFingerprints []string          `json:"inbound_fingerprints,omitempty"`
	TOFUPins            map[string]string `json:"tofu_pins,omitempty"`
}

// GetPeerStoreInitErr returns any error encountered while creating or deriving the peer store path [P1-A]
func (p *PeerServer) GetPeerStoreInitErr() error {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	return p.peerStoreInitErr
}

// GetPeersPath returns the filesystem path to the peer store for this PeerServer instance [P1-A]
func (p *PeerServer) GetPeersPath() string {
	p.Lock.RLock()
	if p.peerStorePath != "" {
		parentDir := filepath.Dir(p.peerStorePath)
		subDir, _ := networkSubDir(p.getNetworkIDLocked())
		expectedDir := p.DataDir
		if subDir != "" && expectedDir != "" && !strings.EqualFold(filepath.Base(filepath.Clean(expectedDir)), subDir) {
			expectedDir = filepath.Join(expectedDir, subDir)
		}
		if p.DataDir == "" || filepath.Clean(parentDir) == filepath.Clean(expectedDir) {
			path := p.peerStorePath
			p.Lock.RUnlock()
			return path
		}
	}
	p.Lock.RUnlock()

	p.Lock.Lock()
	defer p.Lock.Unlock()
	path, err := derivePeerStorePath(p.DataDir, p.getNetworkIDLocked())
	p.peerStorePath = path
	p.peerStoreInitErr = err
	if err != nil {
		p.peerStoreCorrupted = true
	}
	return path
}

// SetDataDir updates the instance data directory and refreshes the peer store path [P1-A]
func (p *PeerServer) SetDataDir(dir string) error {
	p.lifecycleLock.Lock()
	defer p.lifecycleLock.Unlock()

	if p.state != ServerStateStopped {
		return fmt.Errorf("cannot change data directory after server has started (state: %s, only allowed when stopped)", p.state)
	}
	p.banPersistWg.Wait() // pending ban writes belong to the old directory

	p.savePeersLock.Lock()
	p.lastPeerStoreSave = time.Time{}
	p.peerStoreDirty = false
	defer p.savePeersLock.Unlock()

	p.tofuLock.Lock()
	defer p.tofuLock.Unlock()

	if len(p.pendingTOFU) > 0 {
		return errors.New("cannot change data directory while TOFU pin is pending")
	}

	p.Lock.Lock()
	p.DataDir = dir
	path, err := derivePeerStorePath(dir, p.getNetworkIDLocked())
	p.peerStorePath = path
	p.peerStoreInitErr = err
	if err != nil {
		p.peerStoreCorrupted = true
		p.Lock.Unlock()
		return err
	}
	// Clear existing in-memory peers so missing or new store does not inherit pins from previous store!
	p.newPeers = make(map[string]*PeerInfo)
	p.triedPeers = make(map[string]*PeerInfo)
	p.Peers = []string{}
	p.dialablePeers = nil
	p.failedPins = make(map[string]string)
	p.pendingTOFU = make(map[string]*pendingPin)
	p.tofuPins = make(map[string]string)
	p.peerStoreCorrupted = false
	p.DHT = NewRoutingTable(":" + p.Port)
	p.Lock.Unlock()

	p.banLock.Lock()
	p.bannedIPs = make(map[string]time.Time)
	p.banScores = make(map[string]banScoreEntry)
	p.rateTrackers = make(map[string]*peerRateTracker)
	p.handshakeTrackers = make(map[string]tokenBucket)
	p.skewStrikes = make(map[string][]time.Time)
	p.banLock.Unlock()

	p.syncStateMu.Lock()
	p.peerTipClaims = make(map[string]peerTipClaim)
	p.syncFailures = make(map[string]syncFailure)
	p.initialSyncDone = false
	p.lastSyncSuccess = time.Time{}
	p.syncStateMu.Unlock()

	p.inboundIdentityMu.Lock()
	p.inboundFingerprints = make(map[string]struct{})
	p.inboundFingerprintOrder = nil
	p.inboundIdentityMu.Unlock()

	p.closeOutboundSessions(nil)
	p.loadPeers()
	p.loadWhitelist()
	p.loadBans()
	return nil
}

// SetNetworkID updates the instance network ID and refreshes the peer store path [P1-A]
func (p *PeerServer) SetNetworkID(netID string) error {
	normID, _, err := parseNetworkID(netID)
	if err != nil {
		return err
	}

	p.lifecycleLock.Lock()
	defer p.lifecycleLock.Unlock()

	if p.state != ServerStateStopped {
		return fmt.Errorf("cannot change network ID after server has started (state: %s, only allowed when stopped)", p.state)
	}
	p.banPersistWg.Wait() // pending ban writes belong to the old network

	p.savePeersLock.Lock()
	p.lastPeerStoreSave = time.Time{}
	p.peerStoreDirty = false
	defer p.savePeersLock.Unlock()

	p.tofuLock.Lock()
	defer p.tofuLock.Unlock()

	if len(p.pendingTOFU) > 0 {
		return errors.New("cannot change network ID while TOFU pin is pending")
	}

	// Remove stale registry mapping under old network ID
	UnregisterPeerServer(p)

	p.Lock.Lock()
	p.netIDVal.Store(&normID)
	p.AllowPrivatePeers = isPrivatePeersAllowedForNetwork(normID)
	path, err := derivePeerStorePath(p.DataDir, normID)
	p.peerStorePath = path
	p.peerStoreInitErr = err
	if err != nil {
		p.peerStoreCorrupted = true
		p.Lock.Unlock()
		return err
	}
	// Clear existing in-memory peers so missing or new store does not inherit pins from previous store!
	p.newPeers = make(map[string]*PeerInfo)
	p.triedPeers = make(map[string]*PeerInfo)
	p.Peers = []string{}
	p.dialablePeers = nil
	p.failedPins = make(map[string]string)
	p.pendingTOFU = make(map[string]*pendingPin)
	p.tofuPins = make(map[string]string)
	p.peerStoreCorrupted = false
	p.DHT = NewRoutingTable(":" + p.Port)
	p.Lock.Unlock()

	p.banLock.Lock()
	p.bannedIPs = make(map[string]time.Time)
	p.banScores = make(map[string]banScoreEntry)
	p.rateTrackers = make(map[string]*peerRateTracker)
	p.handshakeTrackers = make(map[string]tokenBucket)
	p.skewStrikes = make(map[string][]time.Time)
	p.banLock.Unlock()

	p.syncStateMu.Lock()
	p.peerTipClaims = make(map[string]peerTipClaim)
	p.syncFailures = make(map[string]syncFailure)
	p.initialSyncDone = false
	p.lastSyncSuccess = time.Time{}
	p.syncStateMu.Unlock()

	p.inboundIdentityMu.Lock()
	p.inboundFingerprints = make(map[string]struct{})
	p.inboundFingerprintOrder = nil
	p.inboundIdentityMu.Unlock()

	p.closeOutboundSessions(nil)
	p.loadPeers()
	p.loadWhitelist()
	p.loadBans()
	return nil
}

// loadPeers loads known peer addresses and pinned TOFU fingerprints from disk [Phase 5, F-04, P1-A]
func (p *PeerServer) loadPeers() {
	p.Lock.RLock()
	initErr := p.peerStoreInitErr
	p.Lock.RUnlock()
	if initErr != nil {
		p.Lock.Lock()
		p.peerStoreCorrupted = true
		p.Lock.Unlock()
		fmt.Printf("[P2P] CRITICAL: Peer store path initialization failed (%v). P2P entering fail-closed mode.\n", initErr)
		return
	}
	path := p.GetPeersPath()
	if path == "" {
		p.Lock.Lock()
		p.peerStoreCorrupted = true
		p.Lock.Unlock()
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return // Clean first run on new installation
		}
		// F-04: Non-NotExist errors (permission denied, disk error) must enter fail-closed mode!
		p.Lock.Lock()
		p.peerStoreCorrupted = true
		p.Lock.Unlock()
		fmt.Printf("[P2P] CRITICAL: Failed to read peer store at %s (%v). P2P entering fail-closed mode.\n", path, err)
		return
	}

	p.Lock.Lock()
	defer p.Lock.Unlock()

	if p.newPeers == nil {
		p.newPeers = make(map[string]*PeerInfo)
	}
	if p.triedPeers == nil {
		p.triedPeers = make(map[string]*PeerInfo)
	}
	if p.tofuPins == nil {
		p.tofuPins = make(map[string]string)
	}

	// 1. Attempt to unmarshal into VersionedPeerStore
	var store VersionedPeerStore
	if err := json.Unmarshal(data, &store); err == nil {
		// Strict schema and version validation [F-04]:
		// Version must be exactly 1 (current supported schema version)
		if store.Version != 1 {
			p.preserveCorruptPeerStore(path, data, fmt.Sprintf("Unsupported peer store version %d in %s", store.Version, path))
			return
		}
		// NetworkID must match active network
		if store.NetworkID == "" || store.NetworkID != p.getNetworkIDLocked() {
			p.preserveCorruptPeerStore(path, data, fmt.Sprintf("Peer store network ID mismatch or missing: store has '%s', expected '%s'", store.NetworkID, p.getNetworkIDLocked()))
			return
		}
		// Peers array must be non-nil
		if store.Peers == nil {
			p.preserveCorruptPeerStore(path, data, fmt.Sprintf("Peer store has invalid/missing peers list in %s", path))
			return
		}
		if len(store.InboundFingerprints) > 0 {
			p.inboundIdentityMu.Lock()
			if p.inboundFingerprints == nil {
				p.inboundFingerprints = make(map[string]struct{})
			}
			for _, fingerprint := range store.InboundFingerprints {
				if fingerprint == "" {
					continue
				}
				if _, exists := p.inboundFingerprints[fingerprint]; exists {
					continue
				}
				for len(p.inboundFingerprints) >= MaxInboundFingerprints && len(p.inboundFingerprintOrder) > 0 {
					oldest := p.inboundFingerprintOrder[0]
					p.inboundFingerprintOrder = p.inboundFingerprintOrder[1:]
					delete(p.inboundFingerprints, oldest)
				}
				p.inboundFingerprints[fingerprint] = struct{}{}
				p.inboundFingerprintOrder = append(p.inboundFingerprintOrder, fingerprint)
			}
			p.inboundIdentityMu.Unlock()
		}

		for addr, fp := range store.TOFUPins {
			if addr == "" || fp == "" || p.isSelfPeerAddress(addr) {
				continue
			}
			if p.IsLocalMainnet() {
				if err := ValidateLoopbackAddress(addr); err != nil {
					continue
				}
			}
			p.recordTOFUPinLocked(addr, fp)
		}

		now := time.Now()
		for _, info := range store.Peers {
			if info == nil || info.Address == "" || p.isSelfPeerAddress(info.Address) {
				continue
			}
			if p.IsLocalMainnet() {
				if err := ValidateLoopbackAddress(info.Address); err != nil {
					continue // Silently ignore non-loopback cached peers in local mainnet mode without mutating cache file
				}
			}
			if info.CertFingerprint != "" {
				p.recordTOFUPinLocked(info.Address, info.CertFingerprint)
			}
			// Skip stale public peers that have failed without verification or have not been seen for >= 2 hours [v1.0.10]
			if !p.isSeedPeer(info.Address) && info.Failures > 0 {
				if info.LastSeen.IsZero() || now.Sub(info.LastSeen) >= MaxPeerInactivityDuration {
					continue
				}
			}
			if info.CertFingerprint != "" {
				// Peer has pinned certificate fingerprint
				p.triedPeers[info.Address] = info
			} else {
				// Peer has no pinned fingerprint; untrusted/unpinned, requires explicit bootstrap
				p.newPeers[info.Address] = info
			}
		}
		p.rebuildPeersListLocked()
		p.peerStoreCorrupted = false
		fmt.Printf("[P2P] Loaded %d known peers from versioned store %s\n", len(p.Peers), path)
		return
	}

	// 2. Legacy fallback: JSON array of string addresses (untrusted/unpinned)
	var legacyList []string
	if err := json.Unmarshal(data, &legacyList); err == nil {
		for _, addr := range legacyList {
			if addr == "" || p.isSelfPeerAddress(addr) {
				continue
			}
			if p.IsLocalMainnet() {
				if err := ValidateLoopbackAddress(addr); err != nil {
					continue
				}
			}
			if len(p.newPeers) < MaxAddressBookSize {
				p.newPeers[addr] = &PeerInfo{
					Address:         addr,
					LastSeen:        time.Now(),
					NetworkID:       p.getNetworkIDLocked(),
					CertFingerprint: "", // Untrusted/unpinned: requires explicit TOFU bootstrap
				}
			}
		}
		p.rebuildPeersListLocked()
		p.peerStoreCorrupted = false
		fmt.Printf("[P2P] Loaded %d legacy unpinned peers from %s\n", len(p.Peers), path)
		return
	}

	// 3. Corrupt or malformed peer store: FAIL CLOSED [Phase 5, Follow-up Point 4, Point 9]
	// Never silently reset pins or fall back to unpinned trust. Preserve the file for diagnosis,
	// and disable TOFU bootstrapping/re-pinning to prevent Person-In-The-Middle attacks.
	p.preserveCorruptPeerStore(path, data, fmt.Sprintf("Peer store %s is corrupt or malformed", path))
}

func (p *PeerServer) preserveCorruptPeerStore(path string, data []byte, reason string) {
	p.peerStoreCorrupted = true
	if p.peerStoreInitErr == nil {
		p.peerStoreInitErr = errors.New(reason)
	}
	corruptBackup := path + ".corrupt"
	if _, err := os.Stat(corruptBackup); os.IsNotExist(err) {
		_ = os.WriteFile(corruptBackup, data, 0600)
	} else {
		// Timestamped forensic snapshot to ensure earlier corrupt backups are never overwritten [Follow-up Point 9]
		timestampedBackup := fmt.Sprintf("%s.corrupt.%d", path, time.Now().UnixNano())
		_ = os.WriteFile(timestampedBackup, data, 0600)
	}
	fmt.Printf("[P2P] CRITICAL: %s! Preserved at %s. P2P entering fail-closed mode: TOFU bootstrapping and auto-pinning disabled to prevent Person-In-The-Middle attacks.\n", reason, corruptBackup)
}

// Failure injection hooks for deterministic unit testing of savePeers I/O stages [P1 Review]
var (
	savePeersMarshalHook    func(v any) ([]byte, error)
	savePeersMkdirAllHook   func(path string, perm os.FileMode) error
	savePeersCreateTempHook func(dir, pattern string) (*os.File, error)
	savePeersChmodTempHook  func(name string, mode os.FileMode) error
	savePeersWriteHook      func(f *os.File, b []byte) (int, error)
	savePeersSyncHook       func(f *os.File) error
	savePeersCloseHook      func(f *os.File) error
	savePeersRenameHook     func(oldpath, newpath string) error
	tofuPreSaveHook         func(peerAddr string)
	serverStartingHook      func()
	serverStoppingHook      func()
	dialPreTOFUHook         func(peerAddr string)
	peerStoreMutationHook   func(op string, addr string)
	peerStoreMutationHookMu sync.RWMutex
	serverCycleCleanupHook  func(cycleID uint64)
)

func getPeerStoreMutationHook() func(op string, addr string) {
	peerStoreMutationHookMu.RLock()
	defer peerStoreMutationHookMu.RUnlock()
	return peerStoreMutationHook
}

// savePeers persists known peer addresses and pinned TOFU fingerprints via atomic write with fsync [N-10, Phase 5].
//
// Lock Ordering Architecture [P1 Final Blocker]:
// 1. p.savePeersLock (exclusive mutex, serializes the entire snapshot -> marshal -> write -> sync -> rename transaction)
// 2. p.Lock (read-lock RLock, acquired briefly ONLY to snapshot and deep-copy peer maps)
//
// Deadlock Prevention Rule:
// NEVER acquire p.savePeersLock while holding p.Lock. p.savePeersLock is always acquired first, and
// p.Lock is released before any I/O or disk operations proceed.
func (p *PeerServer) savePeers() error {
	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()
	return p.savePeersLocked()
}

// savePeersLocked performs atomic peer store persistence while caller already holds p.savePeersLock.
func (p *PeerServer) savePeersLocked() error {
	p.Lock.RLock()
	if p.peerStoreInitErr != nil {
		p.Lock.RUnlock()
		return fmt.Errorf("peer store path initialization failed: %w", p.peerStoreInitErr)
	}
	if p.peerStoreCorrupted {
		// Fail-closed guard: NEVER overwrite a corrupted peer store with an empty table [Follow-up Point 4]
		p.Lock.RUnlock()
		return fmt.Errorf("refusing to save peers: peer store is in corrupt state")
	}

	store := VersionedPeerStore{
		Version:   1,
		NetworkID: p.getNetworkIDLocked(),
		Peers:     make([]*PeerInfo, 0, len(p.triedPeers)+len(p.newPeers)),
	}
	if len(p.tofuPins) > 0 {
		store.TOFUPins = make(map[string]string, len(p.tofuPins))
		for addr, fp := range p.tofuPins {
			if addr != "" && fp != "" {
				store.TOFUPins[addr] = fp
			}
		}
	}
	// Deep-copy every PeerInfo value while holding p.Lock.RLock() [P1 Final Blocker]
	for _, info := range p.triedPeers {
		if info != nil && info.Address != "" {
			cp := *info
			store.Peers = append(store.Peers, &cp)
		}
	}
	for addr, info := range p.newPeers {
		if info != nil && info.Address != "" {
			if _, exists := p.triedPeers[addr]; !exists {
				cp := *info
				store.Peers = append(store.Peers, &cp)
			}
		}
	}
	p.Lock.RUnlock()

	var data []byte
	var err error
	if savePeersMarshalHook != nil {
		data, err = savePeersMarshalHook(store)
	} else {
		data, err = json.MarshalIndent(store, "", "  ")
	}
	if err != nil {
		return fmt.Errorf("failed to marshal peer store: %w", err)
	}

	path := p.GetPeersPath()
	dir := filepath.Dir(path)
	if savePeersMkdirAllHook != nil {
		err = savePeersMkdirAllHook(dir, 0700)
	} else {
		err = os.MkdirAll(dir, 0700)
	}
	if err != nil {
		return fmt.Errorf("failed to create peer store directory %s: %w", dir, err)
	}

	// Unique temporary file for concurrent-safe atomic persistence [Follow-up Point 6]
	var tmpFile *os.File
	if savePeersCreateTempHook != nil {
		tmpFile, err = savePeersCreateTempHook(dir, "peers-*.tmp")
	} else {
		tmpFile, err = os.CreateTemp(dir, "peers-*.tmp")
	}
	if err != nil {
		return fmt.Errorf("failed to create temporary peer store file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	if savePeersChmodTempHook != nil {
		err = savePeersChmodTempHook(tmpPath, 0600)
	} else {
		err = os.Chmod(tmpPath, 0600)
	}
	if err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to chmod temporary peer store file: %w", err)
	}

	// Verify 0600 permissions on temp file before rename
	if runtime.GOOS != "windows" {
		if fi, statErr := tmpFile.Stat(); statErr != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("failed to stat temporary peer store file: %w", statErr)
		} else if fi.Mode().Perm() != 0600 {
			_ = tmpFile.Close()
			return fmt.Errorf("temporary peer store file permissions %o != expected 0600", fi.Mode().Perm())
		}
	}

	if savePeersWriteHook != nil {
		_, err = savePeersWriteHook(tmpFile, data)
	} else {
		_, err = tmpFile.Write(data)
	}
	if err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write temporary peer store file: %w", err)
	}

	if savePeersSyncHook != nil {
		err = savePeersSyncHook(tmpFile)
	} else {
		err = tmpFile.Sync()
	}
	if err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync temporary peer store file: %w", err)
	}

	var closeErr error
	if savePeersCloseHook != nil {
		closeErr = savePeersCloseHook(tmpFile)
		_ = tmpFile.Close()
	} else {
		closeErr = tmpFile.Close()
	}
	if closeErr != nil {
		return fmt.Errorf("failed to close temporary peer store file: %w", closeErr)
	}

	if savePeersRenameHook != nil {
		err = savePeersRenameHook(tmpPath, path)
	} else {
		err = os.Rename(tmpPath, path)
		if err != nil && runtime.GOOS == "windows" {
			for retry := 0; retry < 5 && err != nil; retry++ {
				time.Sleep(10 * time.Millisecond)
				err = os.Rename(tmpPath, path)
			}
		}
	}
	if err != nil {
		// F-02: Do NOT speculatively delete the existing file. Preserve old destination and return.
		return fmt.Errorf("failed to rename temporary peer store file: %w", err)
	}
	tmpPath = "" // rename succeeded atomically
	p.lastPeerStoreSave = time.Now()
	p.peerStoreDirty = false
	p.peerStoreWrites.Add(1)
	return nil
}

// ingestPeerAddresses processes inbound PEERS_LIST entries with bounded slice length, bounded new disk
// persistence writes, and at most one self-announcement reachability probe per message. remoteHost is
// the peer that sent the list; only a peer that connected to this node (inbound) may announce itself.
func (p *PeerServer) ingestPeerAddresses(peers []string, remoteHost string, inbound bool, quitCh <-chan struct{}) {
	if len(peers) > maxInboundPeersPerMessage {
		peers = peers[:maxInboundPeersPerMessage]
	}
	addedNew := 0
	selfAnnounced := !inbound || remoteHost == ""
	// Peers from one message are saved with a single peer store write.
	var added []string
	defer func() { p.persistGossipedPeers(added) }()
	for _, rawPeer := range peers {
		if quitCh != nil {
			select {
			case <-quitCh:
				return
			default:
			}
		}
		trimmedPeer := strings.TrimSpace(rawPeer)
		if trimmedPeer == "" {
			continue
		}
		host, portStr, splitErr := net.SplitHostPort(trimmedPeer)
		if splitErr == nil && (host == "" || host == "0.0.0.0" || host == "::") && portStr != "" {
			if !selfAnnounced {
				p.verifyAndAddInboundPeer(net.JoinHostPort(remoteHost, portStr))
				selfAnnounced = true
				if addedNew >= maxNewPeersPerMessage {
					return
				}
			}
			continue
		}
		if addedNew >= maxNewPeersPerMessage {
			if selfAnnounced {
				return
			}
			continue
		}
		peer, ok := p.gossipAddress(trimmedPeer, remoteHost)
		if ok && !p.isPeerUnreachable(peer) && !p.isSelfPeerAddress(peer) {
			if changed, err := p.addPeer(peer, false); err == nil && changed {
				added = append(added, peer)
				addedNew++
				if addedNew >= maxNewPeersPerMessage && selfAnnounced {
					return
				}
			}
		}
	}
}

// ingestDHTNodes processes DHT_NODES entries from the peer at remoteHost, capped at KademliaK and
// maxNewPeersPerMessage new inserts.
func (p *PeerServer) ingestDHTNodes(nodes []DHTNodeInfo, remoteHost string, quitCh <-chan struct{}) {
	if len(nodes) > KademliaK {
		nodes = nodes[:KademliaK]
	}
	addedNew := 0
	var added []string
	defer func() { p.persistGossipedPeers(added) }()
	for _, node := range nodes {
		if quitCh != nil {
			select {
			case <-quitCh:
				return
			default:
			}
		}
		peer, ok := p.gossipAddress(node.Address, remoteHost)
		if !ok || p.isPeerUnreachable(peer) || p.isSelfPeerAddress(peer) {
			continue
		}
		if !p.HasPeer(peer) {
			if addedNew >= maxNewPeersPerMessage {
				return
			}
			// The routing table learns the node only after addPeer accepted it (address,
			// private-range, subnet and capacity checks); addPeer updates the DHT itself.
			if changed, err := p.addPeer(peer, false); err == nil && changed {
				added = append(added, peer)
				addedNew++
			}
		} else if p.DHT != nil && !p.isPeerStale(peer) {
			p.DHT.Update(peer)
		}
	}
}

// startPeerDiscoveryGossip periodically queries known peers for newly discovered network nodes
func (p *PeerServer) startPeerDiscoveryGossip(cycle *serverCycle) {
	defer cycle.wg.Done()

	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	firstRound := true

	for {
		if firstRound {
			firstRound = false
		} else {
			select {
			case <-ticker.C:
			case <-cycle.quitChan:
				return
			}
		}

		// Untested addresses are asked only while no verified peer is known; probeNewPeers checks them.
		peers, untested := p.relayTargets()
		if len(peers) == 0 {
			peers = untested
		}
		if len(peers) == 0 {
			continue
		}

		// Bound concurrency: randomly sample at most 8 peers per round to prevent goroutine explosion
		peers = samplePeers(peers, 8)

		for _, peer := range peers {
			select {
			case <-cycle.quitChan:
				return
			default:
			}

			done, admitted := p.registerOutboundWork()
			if !admitted {
				return
			}
			go func(target string, doneFunc func()) {
				defer doneFunc()

				select {
				case <-cycle.quitChan:
					return
				default:
				}

				// 0. Self-announce our listening P2P port so public nodes not in DNS seeds can be discovered and verified
				if p.shouldSelfAnnounceTo(target) {
					_ = p.SendMessage(target, Message{
						NetworkID: p.GetNetworkID(),
						Type:      "PEERS_LIST",
						Payload:   []string{":" + p.Port},
					})
				}

				// 1. Query peer for newly discovered network peers
				resp, err := p.QueryPeer(target, Message{
					NetworkID: p.GetNetworkID(),
					Type:      "GET_PEERS",
					Payload:   nil,
				}, 4*time.Second)

				if err == nil && resp.Type == "PEERS_LIST" {
					select {
					case <-cycle.quitChan:
						return
					default:
					}

					if b, perr := resp.PayloadBytes(); perr == nil {
						if peerList, derr := decodeJSONArrayPrefix[string](b, maxInboundPeersPerMessage); derr == nil {
							p.ingestPeerAddresses(peerList, extractHost(target), false, cycle.quitChan)
						}
					}
				}

				// 2. Kademlia DHT neighborhood exploration
				select {
				case <-cycle.quitChan:
					return
				default:
				}

				randTarget := GenerateRandomTarget()
				dhtResp, err := p.QueryPeer(target, Message{
					NetworkID: p.GetNetworkID(),
					Type:      "DHT_FIND_NODE",
					Payload:   hex.EncodeToString(randTarget[:]),
				}, 4*time.Second)

				if err == nil && dhtResp.Type == "DHT_NODES" {
					select {
					case <-cycle.quitChan:
						return
					default:
					}

					if b, perr := dhtResp.PayloadBytes(); perr == nil {
						if discovered, derr := decodeJSONArrayPrefix[DHTNodeInfo](b, KademliaK); derr == nil {
							p.ingestDHTNodes(discovered, extractHost(target), cycle.quitChan)
						}
					}
				}
			}(peer, done)
		}
	}
}

// startSyncWorker periodically syncs chainwork with known peers
func (p *PeerServer) startSyncWorker(cycle *serverCycle) {
	defer cycle.wg.Done()

	select {
	case <-time.After(2 * time.Second):
	case <-cycle.quitChan:
		return
	}

	select {
	case <-cycle.quitChan:
		return
	default:
		p.SyncBestPeer()
	}

	syncTicker := time.NewTicker(15 * time.Second)
	defer syncTicker.Stop()

	syncCycle := 0
	for {
		select {
		case <-syncTicker.C:
			// Isolated (empty address book) or periodic refresh: re-dial seeds so a node that lost
			// its internet link rejoins the network without a restart.
			if len(p.GetDialablePeers()) == 0 && len(p.GetPeers()) == 0 {
				p.clearAllPeerUnreachable()
				p.ReseedPeers()
			} else if syncCycle%4 == 3 {
				p.ReseedPeers()
			}
			p.SyncBestPeer()
			syncCycle++
			if syncCycle%2 == 0 {
				// Runs beside the block sync so slow mempool peers cannot delay the next round.
				p.launchMempoolSync()
			}
			if syncCycle%8 == 7 {
				p.goTracked(func() { _, _ = p.PruneStalePeers() })
			}
		case <-cycle.quitChan:
			return
		}
	}
}

// StartServer starts the hardened P2P TCP socket listener [P1-A Lifecycle Hardening].
func (p *PeerServer) StartServer() {
	cycle, ok := p.beginStartCycle()
	if !ok {
		return
	}
	p.listenAndRunCycle(cycle)
}

func (p *PeerServer) beginStartCycle() (*serverCycle, bool) {
	p.lifecycleLock.Lock()
	if p.state != ServerStateStopped {
		p.lifecycleLock.Unlock()
		return nil, false // Idempotent: already starting, running, or stopping
	}

	p.Lock.RLock()
	initErr := p.peerStoreInitErr
	p.Lock.RUnlock()
	if initErr != nil {
		p.lifecycleLock.Unlock()
		fmt.Printf("[P2P] CRITICAL: Refusing to start server due to peer store initialization failure: %v\n", initErr)
		return nil, false
	}

	p.currentCycle++
	cycle := &serverCycle{
		id:          p.currentCycle,
		quitChan:    make(chan struct{}),
		doneChan:    make(chan struct{}),
		activeConns: make(map[net.Conn]struct{}),
	}
	p.activeCycle = cycle

	p.stopLock.Lock()
	p.quitChan = cycle.quitChan
	p.serverDone = cycle.doneChan
	p.stopLock.Unlock()

	p.state = ServerStateStarting
	p.serverStarted = false
	p.lifecycleLock.Unlock()
	return cycle, true
}

func (p *PeerServer) listenAndRunCycle(cycle *serverCycle) {
	if serverStartingHook != nil {
		serverStartingHook()
	}
	p.trimAddressBook()

	listenHost := p.Bind
	if listenHost == "" {
		listenHost = ""
	}
	listenAddr := net.JoinHostPort(listenHost, p.Port)
	if p.IsLocalMainnet() {
		listenAddr = net.JoinHostPort("127.0.0.1", p.Port)
	}
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		p.lifecycleLock.Lock()
		if p.activeCycle == cycle {
			cycle.cancelOnce.Do(func() { close(cycle.quitChan) })
			p.state = ServerStateStopped
			p.serverStarted = false
			p.activeCycle = nil
			cycle.doneOnce.Do(func() { close(cycle.doneChan) })
		}
		p.lifecycleLock.Unlock()

		p.stopLock.Lock()
		p.listener = nil
		p.stopLock.Unlock()

		UnregisterPeerServer(p)
		fmt.Printf("[P2P] Failed to listen on port %s: %v\n", p.Port, err)
		return
	}

	p.lifecycleLock.Lock()
	// Check if Stop was called concurrently while binding
	select {
	case <-cycle.quitChan:
		p.lifecycleLock.Unlock()
		_ = listener.Close()
		p.teardownCycle(cycle, nil)
		return
	default:
	}

	if p.state != ServerStateStarting || p.activeCycle != cycle {
		p.lifecycleLock.Unlock()
		_ = listener.Close()
		p.teardownCycle(cycle, nil)
		return
	}

	p.stopLock.Lock()
	p.listener = listener
	p.stopLock.Unlock()

	p.state = ServerStateRunning
	p.serverStarted = true
	RegisterPeerServer(p)
	p.lifecycleLock.Unlock()

	p.runCycle(cycle, listener)
}

func (p *PeerServer) runCycle(cycle *serverCycle, listener net.Listener) {
	defer func() {
		p.teardownCycle(cycle, listener)
	}()

	cycle.wg.Add(1)
	go p.startPeerDiscoveryGossip(cycle)

	cycle.wg.Add(1)
	go p.startSyncWorker(cycle)

	// Keep persistent outbound peer sessions alive.
	cycle.wg.Add(1)
	go p.startPeerSessionHeartbeat(cycle)

	// Periodically prune expired entries across runtime maps without holding cross-lock chains.
	cycle.wg.Add(1)
	go p.startRuntimeMapGCWorker(cycle)

	fmt.Printf("[P2P] Node actively listening on port %s (Network ID: %s | Max Peers: %d)...\n", p.Port, p.GetNetworkID(), p.MaxPeers)

	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-cycle.quitChan:
				return
			default:
			}
			return
		}

		// Register connection in cycle's activeConns before processing
		cycle.connsMu.Lock()
		select {
		case <-cycle.quitChan:
			cycle.connsMu.Unlock()
			_ = conn.Close()
			return
		default:
			cycle.activeConns[conn] = struct{}{}
			cycle.connsMu.Unlock()
		}

		remoteHost := extractHost(conn.RemoteAddr().String())
		// Regtest profile strictly rejects non-loopback peers [L4-8]
		if canon, _, err := parseNetworkID(p.GetNetworkID()); err == nil && canon == "ARMX-REGTEST-1" {
			if remoteHost != "127.0.0.1" && remoteHost != "::1" && remoteHost != "localhost" {
				ip := net.ParseIP(remoteHost)
				if ip == nil || !ip.IsLoopback() {
					cycle.connsMu.Lock()
					delete(cycle.activeConns, conn)
					cycle.connsMu.Unlock()
					_ = conn.Close()
					continue
				}
			}
		}

		if p.IsBanned(remoteHost) {
			_ = conn.SetDeadline(time.Now().Add(1 * time.Second))
			_, _ = conn.Write([]byte("ERROR: Peer is banned\n"))
			cycle.connsMu.Lock()
			delete(cycle.activeConns, conn)
			cycle.connsMu.Unlock()
			_ = conn.Close()
			continue
		}

		p.Lock.RLock()
		disableSubnetLimit := p.DisableSubnetLimit
		requireTLS := p.RequireTLS
		p2pTOFU := p.P2PTOFU
		p.Lock.RUnlock()

		if !p.allowInboundHandshake(conn.RemoteAddr().String()) {
			debugLogf("[P2P][CONN] inbound rejected remote=%s reason=handshake-rate", conn.RemoteAddr().String())
			cycle.connsMu.Lock()
			delete(cycle.activeConns, conn)
			cycle.connsMu.Unlock()
			_ = conn.Close()
			continue
		}

		remoteSubnet := extractSubnet(conn.RemoteAddr().String())
		releaseSlot, rejectMsg, ok := p.tryReserveInboundSlot(remoteSubnet, disableSubnetLimit)
		if !ok {
			debugLogf(
				"[P2P][CONN] inbound rejected remote=%s subnet=%s reason=%q active=%d",
				conn.RemoteAddr().String(),
				remoteSubnet,
				strings.TrimSpace(rejectMsg),
				atomic.LoadInt32(&p.ActiveConns),
			)
			_ = conn.SetDeadline(time.Now().Add(1 * time.Second))
			_, _ = conn.Write([]byte(rejectMsg))
			cycle.connsMu.Lock()
			delete(cycle.activeConns, conn)
			cycle.connsMu.Unlock()
			_ = conn.Close()
			continue
		}

		// Run the transport upgrade and session in their own goroutine so a silent client cannot
		// stall the accept loop.
		go p.serveInboundConn(cycle, conn, remoteSubnet, requireTLS, p2pTOFU, releaseSlot)
	}
}

// serveInboundConn upgrades an accepted connection to TLS (when offered) and runs the P2P session.
func (p *PeerServer) serveInboundConn(cycle *serverCycle, conn net.Conn, remoteSubnet string, requireTLS, p2pTOFU bool, releaseSlot func()) {
	// Opportunistic or strict TLS 1.3 Transport Upgrade [N-08, F1]
	// The first-byte peek has no timeout of its own, so bound it.
	_ = conn.SetDeadline(time.Now().Add(InboundHandshakeTimeout))
	secureConn, isTLS := UpgradeToEncryptedTransportWithConfig(conn, p.inboundServerTLSConfig(p2pTOFU))
	if secureConn != nil {
		_ = conn.SetDeadline(time.Time{})
	}
	if secureConn != nil && (!(requireTLS || p2pTOFU) || isTLS) {
		debugLogf(
			"[P2P][CONN] inbound established remote=%s tls=%t active=%d",
			conn.RemoteAddr().String(),
			isTLS,
			atomic.LoadInt32(&p.ActiveConns),
		)
	}
	if secureConn == nil || ((requireTLS || p2pTOFU) && !isTLS) {
		if secureConn != nil {
			_ = secureConn.Close()
		} else {
			_ = conn.Close()
		}
		cycle.connsMu.Lock()
		delete(cycle.activeConns, conn)
		cycle.connsMu.Unlock()
		if releaseSlot != nil {
			releaseSlot()
		}
		return
	}

	// Update activeConns from raw conn to secureConn
	cycle.connsMu.Lock()
	delete(cycle.activeConns, conn)
	select {
	case <-cycle.quitChan:
		cycle.connsMu.Unlock()
		_ = secureConn.Close()
		if releaseSlot != nil {
			releaseSlot()
		}
		return
	default:
		cycle.activeConns[secureConn] = struct{}{}
		cycle.connsMu.Unlock()
	}

	done, admitted := p.registerOutboundWork()
	if !admitted {
		cycle.connsMu.Lock()
		delete(cycle.activeConns, secureConn)
		cycle.connsMu.Unlock()
		_ = secureConn.Close()
		if releaseSlot != nil {
			releaseSlot()
		}
		return
	}

	go func(sc net.Conn, sn string, doneFunc func(), releaseFn func()) {
		defer func() {
			cycle.connsMu.Lock()
			delete(cycle.activeConns, sc)
			cycle.connsMu.Unlock()
			doneFunc()
		}()
		p.handleConnectionWithRelease(sc, sn, releaseFn)
	}(secureConn, remoteSubnet, done, releaseSlot)
}

func (p *PeerServer) teardownCycle(cycle *serverCycle, listener net.Listener) {
	// 1. Ensure cycle quitChan is closed
	cycle.cancelOnce.Do(func() {
		close(cycle.quitChan)
	})

	// 2. Ensure listener is closed (respecting Level 1 lifecycleLock -> Level 5 stopLock hierarchy)
	p.lifecycleLock.RLock()
	isActive := (p.activeCycle == cycle)
	p.stopLock.Lock()
	if listener != nil {
		_ = listener.Close()
	}
	if isActive && p.listener != nil {
		_ = p.listener.Close()
		p.listener = nil
	}
	p.stopLock.Unlock()
	p.lifecycleLock.RUnlock()

	// 3. Close all remaining active connections to unblock in-flight HandleConnection readers
	cycle.connsMu.Lock()
	for c := range cycle.activeConns {
		_ = c.Close()
	}
	cycle.connsMu.Unlock()

	// Close all outbound sessions
	p.closeOutboundSessions(cycle)

	// 4. Wait for all cycle workers to drain
	cycle.wg.Wait()

	// Persist any deferred metadata-only peer store updates before transitioning to Stopped.
	p.flushDirtyPeers()

	// 5. Unregister from registry and transition state only if this cycle is still the active owner!
	p.lifecycleLock.Lock()
	if p.activeCycle == cycle {
		UnregisterPeerServer(p)
		p.state = ServerStateStopped
		p.serverStarted = false
		p.activeCycle = nil
	}
	p.lifecycleLock.Unlock()

	if serverCycleCleanupHook != nil {
		serverCycleCleanupHook(cycle.id)
	}

	// 6. Signal completion to any Stop() waiters
	cycle.doneOnce.Do(func() {
		close(cycle.doneChan)
	})
}

// rawInboundMessage avoids double JSON serialization/deserialization cycles [N-09]
type rawInboundMessage struct {
	NetworkID string          `json:"network_id"`
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
}

func (p *PeerServer) activeCycleQuitChan() <-chan struct{} {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()
	if p.activeCycle == nil {
		return nil
	}
	return p.activeCycle.quitChan
}

// acquireLargePayloadLease reserves bytes against MaxAggregateLargePayloadBytes with a bounded (~2s) backpressure wait.
func (p *PeerServer) acquireLargePayloadLease(needed int64, deadline time.Time, quitCh <-chan struct{}) (func(), bool) {
	if p == nil || needed <= 0 {
		return func() {}, true
	}
	if needed > MaxAggregateLargePayloadBytes {
		return func() {}, false
	}

	waitLimit := LargePayloadAcquireTimeout
	if !deadline.IsZero() {
		rem := time.Until(deadline)
		if rem <= 0 {
			return func() {}, false
		}
		if rem < waitLimit {
			waitLimit = rem
		}
	}
	waitUntil := time.Now().Add(waitLimit)

	for {
		select {
		case <-quitCh:
			return func() {}, false
		default:
		}

		p.largePayloadMu.Lock()
		if p.largePayloadUsed+needed <= MaxAggregateLargePayloadBytes {
			p.largePayloadUsed += needed
			p.largePayloadMu.Unlock()

			var once sync.Once
			return func() {
				once.Do(func() {
					p.largePayloadMu.Lock()
					p.largePayloadUsed -= needed
					if p.largePayloadUsed < 0 {
						p.largePayloadUsed = 0
					}
					if p.largePayloadNotify != nil {
						close(p.largePayloadNotify)
						p.largePayloadNotify = nil
					}
					p.largePayloadMu.Unlock()
				})
			}, true
		}
		remWait := time.Until(waitUntil)
		if remWait <= 0 {
			p.largePayloadMu.Unlock()
			return func() {}, false
		}
		if p.largePayloadNotify == nil {
			p.largePayloadNotify = make(chan struct{})
		}
		notifyCh := p.largePayloadNotify
		p.largePayloadMu.Unlock()

		timer := time.NewTimer(remWait)
		select {
		case <-notifyCh:
			timer.Stop()
		case <-timer.C:
			return func() {}, false
		case <-quitCh:
			timer.Stop()
			return func() {}, false
		}
	}
}

func (p *PeerServer) acquirePushDecompressSlot(deadline time.Time, quitCh <-chan struct{}) (func(), bool) {
	p.pushDecompressMu.Lock()
	if p.pushDecompressSem == nil {
		p.pushDecompressSem = make(chan struct{}, maxConcurrentPushDecompress)
	}
	sem := p.pushDecompressSem
	p.pushDecompressMu.Unlock()
	return acquireSlot(sem, deadline, quitCh)
}

// acquireSlot takes a slot of sem, waiting at most LargePayloadAcquireTimeout and not beyond a
// non-zero deadline. The returned function frees the slot and may be called more than once.
func acquireSlot(sem chan struct{}, deadline time.Time, quitCh <-chan struct{}) (func(), bool) {
	select {
	case <-quitCh:
		return func() {}, false
	default:
	}

	waitLimit := LargePayloadAcquireTimeout
	if !deadline.IsZero() {
		rem := time.Until(deadline)
		if rem <= 0 {
			return func() {}, false
		}
		if rem < waitLimit {
			waitLimit = rem
		}
	}

	select {
	case sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-sem })
		}, true
	default:
	}

	timer := time.NewTimer(waitLimit)
	select {
	case sem <- struct{}{}:
		timer.Stop()
		var once sync.Once
		return func() {
			once.Do(func() { <-sem })
		}, true
	case <-timer.C:
		return func() {}, false
	case <-quitCh:
		timer.Stop()
		return func() {}, false
	}
}

// readBoundedLineBytes reads a newline-terminated frame up to maxBytes without string conversion copies.
// When onLarge is non-nil and the buffered frame exceeds LargePayloadThresholdBytes, it acquires a lease
// from the aggregate large-payload budget and returns a release closure to the caller.
func readBoundedLineBytes(r *bufio.Reader, maxBytes int, onLarge func() (func(), bool)) ([]byte, func(), error) {
	var buf bytes.Buffer
	releaseLease := func() {}
	leaseAcquired := false
	releaseOnError := func() {
		if leaseAcquired {
			releaseLease()
			releaseLease = func() {}
			leaseAcquired = false
		}
	}

	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			releaseOnError()
			return nil, func() {}, err
		}
		if buf.Len()+len(chunk) > maxBytes {
			releaseOnError()
			return nil, func() {}, fmt.Errorf("message size exceeds hard limit of %d bytes", maxBytes)
		}
		if !leaseAcquired && onLarge != nil && buf.Len()+len(chunk) > LargePayloadThresholdBytes {
			rel, ok := onLarge()
			if !ok {
				return nil, func() {}, errLargePayloadBudgetExhausted
			}
			if rel != nil {
				releaseLease = rel
			}
			leaseAcquired = true
		}
		buf.Write(chunk)
		if !isPrefix {
			break
		}
	}
	return buf.Bytes(), releaseLease, nil
}

// readBoundedLine reads a newline-terminated string up to maxBytes.
// If the stream exceeds maxBytes before encountering a newline, it immediately returns an error [N-13].
func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	data, rel, err := readBoundedLineBytes(r, maxBytes, nil)
	if rel != nil {
		rel()
	}
	if err != nil {
		return "", err
	}
	return string(data), nil
}

type inboundConnSession struct {
	conn                  net.Conn
	remoteIP              string
	remoteAddr            string
	p2pTOFU               bool
	quitCh                <-chan struct{}
	readTimeout           time.Duration
	deadline              time.Time
	identityChecked       bool
	pendingFingerprint    string
	registeredActive      bool
	connMempoolTokens     float64
	connMempoolLastRefill time.Time
	framesProcessed       int
	closeReason           string
}

// HandleConnection processes incoming P2P messages in a persistent stream loop [N-02]
func (p *PeerServer) HandleConnection(conn net.Conn, subnet string) {
	p.handleConnectionWithRelease(conn, subnet, nil)
}

func (p *PeerServer) handleConnectionWithRelease(conn net.Conn, subnet string, releaseSlot func()) {
	p.Lock.RLock()
	p2pTOFU := p.P2PTOFU
	p.Lock.RUnlock()

	remoteAddr := conn.RemoteAddr().String()
	remoteIP := extractHost(remoteAddr)
	connStart := time.Now()

	sess := inboundConnSession{
		conn:                  conn,
		remoteIP:              remoteIP,
		remoteAddr:            remoteAddr,
		p2pTOFU:               p2pTOFU,
		quitCh:                p.activeCycleQuitChan(),
		readTimeout:           InboundHandshakeTimeout,
		deadline:              connStart.Add(InboundHandshakeTimeout),
		connMempoolTokens:     3.0,
		connMempoolLastRefill: connStart,
		closeReason:           "normal_close",
	}

	defer func() {
		if sess.registeredActive {
			p.inboundSessionsMu.Lock()
			delete(p.activeInboundConns, conn)
			p.inboundSessionsMu.Unlock()
		}

		activeBefore := atomic.LoadInt32(&p.ActiveConns)
		_ = conn.Close()
		if releaseSlot != nil {
			releaseSlot()
		} else {
			atomic.AddInt32(&p.ActiveConns, -1)
			p.connLock.Lock()
			p.subnetConns[subnet]--
			if p.subnetConns[subnet] <= 0 {
				delete(p.subnetConns, subnet)
			}
			p.connLock.Unlock()
		}
		activeAfter := atomic.LoadInt32(&p.ActiveConns)
		reason := sess.closeReason
		if reason == "" {
			reason = "normal_close"
		}
		debugLogf(
			"[P2P][CONN] inbound closed remote=%s reason=%s duration=%s msgs=%d active_before=%d active=%d",
			remoteAddr,
			reason,
			time.Since(connStart).Round(time.Millisecond),
			sess.framesProcessed,
			activeBefore,
			activeAfter,
		)
	}()

	reader := bufio.NewReader(conn)
	if p.IsBanned(remoteIP) {
		sess.closeReason = "banned"
		return
	}

	// Keep reading messages until client disconnects, is banned, or deadline expires [N-02]
	for {
		if p.IsBanned(remoteIP) {
			sess.closeReason = "banned"
			return
		}
		_ = conn.SetDeadline(sess.deadline)
		rawLine, releaseLease, err := readBoundedLineBytes(reader, MaxIncomingPacketSize, func() (func(), bool) {
			return p.acquireLargePayloadLease(MaxIncomingPacketSize, sess.deadline, sess.quitCh)
		})
		if err != nil {
			sess.closeReason = classifyInboundDisconnectReason(err, sess.readTimeout, sess.framesProcessed)
			// Suppress expected EOF, timeout, and peer reset disconnects to prevent log spam.
			if !isBenignDisconnectErr(err) {
				debugLogf(
					"[P2P][CONN] inbound read failed remote=%s error=%v",
					remoteAddr,
					err,
				)
			}
			return
		}

		if !p.processInboundFrame(&sess, rawLine, releaseLease) {
			if sess.closeReason == "" || sess.closeReason == "normal_close" {
				if p.IsBanned(remoteIP) {
					sess.closeReason = "banned"
				} else {
					sess.closeReason = "protocol_drop"
				}
			}
			return
		}
	}
}

func (p *PeerServer) processInboundFrame(sess *inboundConnSession, rawLine []byte, releaseLease func()) bool {
	if releaseLease != nil {
		defer releaseLease()
	}

	trimmed := bytes.TrimSpace(rawLine)
	if len(trimmed) == 0 {
		return true
	}

	var msg rawInboundMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		p.AddBanScore(sess.remoteIP, 10)
		return !p.IsBanned(sess.remoteIP)
	}

	// Network protocol magic validation (drop cross-chain / alien packets) [C-33]
	if msg.NetworkID != p.GetNetworkID() {
		p.AddBanScore(sess.remoteIP, 10)
		return !p.IsBanned(sess.remoteIP)
	}

	// Rate limiting and abusive behavior ban score [N-15, T1]; immediately disconnect if already or newly banned.
	if p.IsBanned(sess.remoteIP) {
		return false
	}
	if !p.AllowMessage(sess.remoteIP, msg.Type) {
		return !p.IsBanned(sess.remoteIP)
	}

	// Per-connection GET_MEMPOOL rate limit (burst 3, refill 1/8s = 7.5 req/min matching per-IP bucket)
	if msg.Type == "GET_MEMPOOL" && !p.isRateLimitDisabled() && !p.isWhitelisted(sess.remoteIP) {
		now := time.Now()
		if elapsed := now.Sub(sess.connMempoolLastRefill).Seconds(); elapsed > 0 {
			sess.connMempoolTokens += elapsed * (1.0 / 8.0)
			if sess.connMempoolTokens > 3.0 {
				sess.connMempoolTokens = 3.0
			}
			sess.connMempoolLastRefill = now
		}
		if sess.connMempoolTokens < 1.0 {
			return true
		}
		sess.connMempoolTokens -= 1.0
	}

	if !sess.identityChecked {
		sess.pendingFingerprint = extractCertPubkeyFingerprint(sess.conn)
		if sess.p2pTOFU {
			if err := p.verifyOrRecordInboundIdentity(sess.remoteIP, sess.pendingFingerprint); err != nil {
				sess.closeReason = "identity_rejected"
				core.LogDebug(core.LogCategoryDiscovery, "Rejected inbound peer identity from %s: %v", sess.remoteAddr, err)
				return false
			}
		}
		sess.identityChecked = true
	}

	sess.framesProcessed++

	// Extend socket read deadline strictly after peer passes network, ban, rate, and identity checks.
	if sess.readTimeout != AuthenticatedIdleTimeout && (!sess.p2pTOFU || sess.pendingFingerprint != "") {
		sess.readTimeout = AuthenticatedIdleTimeout
		if sess.remoteIP != "" && p.Port != "" {
			if ip := net.ParseIP(sess.remoteIP); ip != nil && !ip.IsLoopback() {
				p.verifyAndAddInboundPeer(net.JoinHostPort(sess.remoteIP, p.Port))
			}
		}
	} else if sess.readTimeout == InboundHandshakeTimeout {
		sess.readTimeout = SocketTimeoutDuration
	}
	sess.deadline = time.Now().Add(sess.readTimeout)

	switch msg.Type {
	case "NEW_BLOCK":
		if len(msg.Payload) == 0 {
			return true
		}
		block, err := decodeBoundedBlock(msg.Payload)
		if err != nil {
			return true
		}
		p.ProcessIncomingBlock(block, sess.remoteIP, sess.remoteAddr)

	case "PUSH_BLOCKS":
		if len(msg.Payload) == 0 {
			return true
		}
		pr, err := decodeBlockRangeResponse(msg.Payload)
		if err != nil {
			if errors.Is(err, errJSONArrayTooLong) {
				// Same penalty handlePushedBlocks applies to an oversized push.
				p.AddBanScore(sess.remoteIP, 20)
				return !p.IsBanned(sess.remoteIP)
			}
			return true
		}
		msg.Payload = nil
		if pr.Z != "" || pr.Enc != "" {
			// Release reader lease first so one connection never holds nested large-payload leases.
			if releaseLease != nil {
				releaseLease()
			}
			decompRel, ok := p.acquirePushDecompressSlot(sess.deadline, sess.quitCh)
			if !ok {
				return false
			}
			inflateRel, ok2 := p.acquireLargePayloadLease(MaxIncomingPacketSize, sess.deadline, sess.quitCh)
			if !ok2 {
				decompRel()
				return false
			}
			expandErr := pr.expandBlocks()
			inflateRel()
			decompRel()
			if expandErr != nil {
				core.LogWarn(core.LogCategoryNet, "Bad compressed PUSH_BLOCKS from peer %s: %v", sess.remoteIP, expandErr)
				p.AddBanScore(sess.remoteIP, 10)
				return !p.IsBanned(sess.remoteIP)
			}
		}
		p.handlePushedBlocks(pr.Blocks, sess.remoteIP, sess.remoteAddr)

	case "GET_HEIGHT":
		p.Blockchain.Lock.RLock()
		latest := p.Blockchain.GetLatestBlockUnsafe()
		cw := p.Blockchain.GetTotalChainworkUnsafe().String()
		p.Blockchain.Lock.RUnlock()

		respData, err := json.Marshal(Message{
			NetworkID: p.GetNetworkID(),
			Type:      "HEIGHT_RESPONSE",
			Payload:   HeightResponse{Height: latest.Index, LatestHash: latest.Hash, Chainwork: cw},
		})
		if err != nil {
			return false
		}
		_ = sess.conn.SetWriteDeadline(time.Now().Add(SocketTimeoutDuration))
		if _, err := sess.conn.Write(append(respData, '\n')); err != nil {
			return false
		}
		if !sess.registeredActive {
			if sess.pendingFingerprint != "" || !sess.p2pTOFU {
				p.inboundSessionsMu.Lock()
				if p.activeInboundConns == nil {
					p.activeInboundConns = make(map[net.Conn]string)
				}
				p.activeInboundConns[sess.conn] = sess.remoteAddr
				p.inboundSessionsMu.Unlock()
				sess.registeredActive = true
			}
		}

	case "GET_BLOCK_RANGE":
		var req BlockRangeRequest
		if checkJSONArrayLimits(msg.Payload, maxRangeAcceptEncodings) != nil {
			return true
		}
		if err := json.Unmarshal(msg.Payload, &req); err == nil && req.FromIndex >= 0 && req.ToIndex >= req.FromIndex {
			if req.ToIndex-req.FromIndex >= SyncChunkSize {
				req.ToIndex = req.FromIndex + SyncChunkSize - 1
			}

			var blocks []core.Block
			p.Blockchain.Lock.RLock()
			chainLen := len(p.Blockchain.Chain)
			end := req.ToIndex
			if end >= chainLen {
				end = chainLen - 1
			}

			totalBytes := 0
			for i := req.FromIndex; i <= end && i < chainLen; i++ {
				blk := p.Blockchain.Chain[i]
				blkSize := blk.Size()
				// Bounding total chunk size to MaxBlockRangeResponseBytes >= MaxBlockSize [P2-4]
				// Always return at least 1 block even if single block exceeds byte threshold
				if len(blocks) > 0 && totalBytes+blkSize > MaxBlockRangeResponseBytes {
					end = i - 1
					break
				}
				totalBytes += blkSize
				blocks = append(blocks, blk)
			}
			p.Blockchain.Lock.RUnlock()

			// Send response containing the real upper bound (end) processed
			resp := BlockRangeResponse{FromIndex: req.FromIndex, ToIndex: end, Blocks: blocks}
			if acceptsDeflate(req.Accept) {
				if z := p.compressRange(blocks, sess.deadline, sess.quitCh); z != "" {
					resp.Blocks, resp.Enc, resp.Z = nil, encDeflate, z
				}
			}
			respData, err := json.Marshal(Message{
				NetworkID: p.GetNetworkID(),
				Type:      "BLOCK_RANGE_RESPONSE",
				Payload:   resp,
			})
			if err == nil {
				_ = sess.conn.SetWriteDeadline(time.Now().Add(SocketTimeoutDuration))
				_, _ = sess.conn.Write(append(respData, '\n'))
			}
		}

	case "GET_FORKPOINT":
		// Only the first maxForkpointLocators locators are decoded [T6].
		if req, err := decodeForkpointRequest(msg.Payload); err == nil && len(req.Locators) > 0 {
			p.Blockchain.Lock.RLock()
			ancestorHeight := -1
			var ancestorHash string

			// Find highest matching locator in local chain using O(1) store index lookup [T6]
			for _, loc := range req.Locators {
				cleanLoc := strings.ToLower(strings.TrimSpace(loc))
				if len(cleanLoc) != 64 {
					continue
				}
				// Unsafe variant: RLock is already held for the whole locator scan.
				if b, err := p.Blockchain.GetBlockByHashUnsafe(cleanLoc); err == nil && b != nil {
					if b.Index < len(p.Blockchain.Chain) && p.Blockchain.Chain[b.Index].Hash == b.Hash {
						ancestorHeight = b.Index
						ancestorHash = b.Hash
						break
					}
				}
			}
			if ancestorHeight == -1 {
				ancestorHeight = 0
				if len(p.Blockchain.Chain) > 0 {
					ancestorHash = p.Blockchain.Chain[0].Hash
				} else {
					ancestorHash = core.GenesisHash
				}
			}
			p.Blockchain.Lock.RUnlock()

			respData, err := json.Marshal(Message{
				NetworkID: p.GetNetworkID(),
				Type:      "FORKPOINT_RESPONSE",
				Payload: ForkpointResponse{
					AncestorHeight: ancestorHeight,
					AncestorHash:   ancestorHash,
				},
			})
			if err == nil {
				_ = sess.conn.SetWriteDeadline(time.Now().Add(SocketTimeoutDuration))
				_, _ = sess.conn.Write(append(respData, '\n'))
			}
		}

	case "NEW_TX":
		var tx core.Transaction
		if len(msg.Payload) == 0 || json.Unmarshal(msg.Payload, &tx) != nil {
			return true
		}
		p.ProcessIncomingTx(tx, sess.remoteIP)

	case "GET_MEMPOOL":
		if p.Blockchain == nil {
			return true
		}
		p.Blockchain.Lock.RLock()
		totalMp := len(p.Blockchain.Mempool)
		mempoolTxs := make([]core.Transaction, totalMp)
		copy(mempoolTxs, p.Blockchain.Mempool)
		p.Blockchain.Lock.RUnlock()

		if len(mempoolTxs) > 100 {
			mempoolTxs = mempoolTxs[:100]
		}
		respData, err := json.Marshal(Message{
			NetworkID: p.GetNetworkID(),
			Type:      "MEMPOOL_RESPONSE",
			Payload:   mempoolTxs,
		})
		if err == nil {
			_ = sess.conn.SetWriteDeadline(time.Now().Add(SocketTimeoutDuration))
			_, _ = sess.conn.Write(append(respData, '\n'))
		}

	case "MEMPOOL_RESPONSE":
		// Ignored: SyncMempool asks only over its own outbound sessions, where QueryPeer reads the
		// answer. One that arrives here was not requested, and processing it would let a single
		// message carry many transactions past the NEW_TX limit.

	case "GET_PEERS":
		allPeers := p.GetDialablePeers()
		peers := make([]string, 0, len(allPeers))
		for _, candidate := range allPeers {
			if p.isPeerUnreachable(candidate) || p.isSelfPeerAddress(candidate) {
				continue
			}
			// Peers accept only addresses that pass this check, so do not offer any other.
			if _, ok := p.gossipAddress(candidate, sess.remoteIP); !ok {
				continue
			}
			if sess.remoteIP != "" && sess.remoteIP != "127.0.0.1" && sess.remoteIP != "::1" && extractHost(candidate) == sess.remoteIP {
				continue
			}
			if p.isPeerStale(candidate) {
				continue
			}
			// Do not gossip unverified non-seed peers: only advertise peers that the local node
			// has actually verified (handshaked) and are not stale [P2P gossip hardening].
			if !p.isSeedPeer(candidate) && !p.isPeerVerified(candidate) {
				continue
			}
			peers = append(peers, candidate)
		}
		if len(peers) > MaxPeersPerResponse {
			peers = peers[:MaxPeersPerResponse]
		}
		respData, err := json.Marshal(Message{
			NetworkID: p.GetNetworkID(),
			Type:      "PEERS_LIST",
			Payload:   peers,
		})
		if err == nil {
			_ = sess.conn.SetWriteDeadline(time.Now().Add(SocketTimeoutDuration))
			_, _ = sess.conn.Write(append(respData, '\n'))
		}

	case "PEERS_LIST":
		if sess.p2pTOFU && sess.pendingFingerprint == "" {
			return true
		}
		if peerList, err := decodeJSONArrayPrefix[string](msg.Payload, maxInboundPeersPerMessage); err == nil {
			p.ingestPeerAddresses(peerList, sess.remoteIP, true, sess.quitCh)
		}

	case "DHT_PING":
		respData, err := json.Marshal(Message{
			NetworkID: p.GetNetworkID(),
			Type:      "DHT_PONG",
			Payload:   p.DHT.FindClosestNodes(p.DHT.LocalNode.ID, 8),
		})
		if err == nil {
			_ = sess.conn.SetWriteDeadline(time.Now().Add(SocketTimeoutDuration))
			_, _ = sess.conn.Write(append(respData, '\n'))
		}

	case "DHT_FIND_NODE":
		var targetHex string
		_ = json.Unmarshal(msg.Payload, &targetHex)
		var targetID [32]byte
		if tBytes, err := hex.DecodeString(targetHex); err == nil && len(tBytes) == 32 {
			copy(targetID[:], tBytes)
		} else {
			targetID = p.DHT.LocalNode.ID
		}
		closest := p.DHT.FindClosestNodes(targetID, KademliaK)
		respData, err := json.Marshal(Message{
			NetworkID: p.GetNetworkID(),
			Type:      "DHT_NODES",
			Payload:   closest,
		})
		if err == nil {
			_ = sess.conn.SetWriteDeadline(time.Now().Add(SocketTimeoutDuration))
			_, _ = sess.conn.Write(append(respData, '\n'))
		}

	case "DHT_NODES":
		if sess.p2pTOFU && sess.pendingFingerprint == "" {
			return true
		}
		if discovered, err := decodeJSONArrayPrefix[DHTNodeInfo](msg.Payload, KademliaK); err == nil {
			p.ingestDHTNodes(discovered, sess.remoteIP, sess.quitCh)
		}
	}

	return true
}

// ResolveDNSSeed resolves a domain-based or IP-based seed address (host:port) with timeout [N-11]
func ResolveDNSSeed(seedAddr string) []string {
	return resolveDNSSeed(context.Background(), seedAddr, true)
}

// seedResolver turns a seed (host:port) into peer addresses. It returns early, with any result,
// once ctx is cancelled.
type seedResolver func(ctx context.Context, seedAddr string, verbose bool) []string

// resolveDNSSeed resolves a seed; quiet callers (periodic re-seeding) skip the console line.
func resolveDNSSeed(ctx context.Context, seedAddr string, verbose bool) []string {
	if core.IsLocalMainnet() {
		return nil
	}
	seedAddr = strings.TrimSpace(seedAddr)
	if seedAddr == "" {
		return nil
	}
	host, portStr, err := net.SplitHostPort(seedAddr)
	if err != nil {
		return []string{seedAddr}
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{seedAddr}
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil || len(ips) == 0 {
		return []string{seedAddr}
	}

	if verbose {
		fmt.Printf("[DNS Seed] Resolved '%s' to %d peer address(es): %v\n", host, len(ips), ips)
	}

	var results []string
	seen := make(map[string]bool)
	for _, ip := range ips {
		addr := net.JoinHostPort(ip, portStr)
		if !seen[addr] {
			seen[addr] = true
			results = append(results, addr)
		}
	}
	if len(results) == 0 && !seen[seedAddr] {
		results = append(results, seedAddr)
	}
	return results
}

// AddPeer registers a new peer address and updates the peer registry file [N-05, N-16, P1-A].
func (p *PeerServer) AddPeer(peerAddress string) error {
	_, err := p.addPeer(peerAddress, true)
	return err
}

// addPeer is AddPeer with persistence chosen by the caller. changed reports whether the address
// book now holds the address where it did not before (a new entry, or a resolved IP replacing an
// equivalent DNS entry). With persist=false the caller must save the peer store once for the
// whole batch (see persistGossipedPeers).
func (p *PeerServer) addPeer(peerAddress string, persist bool) (changed bool, err error) {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()

	if peerAddress == "" || p.isSelfPeerAddress(peerAddress) || p.isPeerUnreachable(peerAddress) {
		return false, nil
	}
	host, portStr, err := net.SplitHostPort(peerAddress)
	if err != nil || host == "" || portStr == "" {
		return false, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return false, nil
	}

	// [N-05, N-16] Filter loopback and private IP addresses in public production mode
	ip := net.ParseIP(host)
	if !p.networkAllowsPeerHost(host, ip) {
		return false, nil
	}
	if ip != nil {
		// One key per endpoint, so that different spellings cannot take several places.
		peerAddress = net.JoinHostPort(ip.String(), strconv.Itoa(port))
	}

	// Local Mainnet mode strictly rejects non-loopback peers
	if p.IsLocalMainnet() {
		if err := ValidateLoopbackAddress(peerAddress); err != nil {
			return false, nil
		}
	}

	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()

	p.Lock.Lock()

	if p.newPeers == nil {
		p.newPeers = make(map[string]*PeerInfo)
	}
	if p.triedPeers == nil {
		p.triedPeers = make(map[string]*PeerInfo)
	}
	if p.tofuPins == nil {
		p.tofuPins = make(map[string]string)
	}

	// Do not duplicate exact or equivalent endpoints (DNS seed vs resolved IP) [v1.0.6 dashboard fix]
	if _, exists := p.triedPeers[peerAddress]; exists {
		p.Lock.Unlock()
		return false, nil
	}
	if _, exists := p.newPeers[peerAddress]; exists {
		p.Lock.Unlock()
		return false, nil
	}
	for existing := range p.triedPeers {
		if p.areEndpointsEquivalent(peerAddress, existing) {
			p.Lock.Unlock()
			return false, nil
		}
	}
	for existing, info := range p.newPeers {
		if p.areEndpointsEquivalent(peerAddress, existing) {
			existingHost, _, _ := net.SplitHostPort(existing)
			newHost, _, _ := net.SplitHostPort(peerAddress)
			replaced := false
			if net.ParseIP(existingHost) == nil && net.ParseIP(newHost) != nil {
				delete(p.newPeers, existing)
				p.newPeers[peerAddress] = info
				info.Address = peerAddress
				if info.SeedHost == "" {
					info.SeedHost = normalizePeerEndpoint(existing)
				}
				p.rebuildPeersListLocked()
				if p.DHT != nil {
					p.DHT.Update(peerAddress)
				}
				replaced = true
			}
			p.Lock.Unlock()
			return replaced, nil
		}
	}

	// [N-12, N-16] Address book capacity (MaxAddressBookSize) and, against Sybil / Eclipse attacks,
	// the number of peers from the same /24 subnet (MaxPeersPerSubnet).
	if !p.admitAddressLocked(peerAddress, false) {
		p.Lock.Unlock()
		return false, nil
	}

	p.newPeers[peerAddress] = &PeerInfo{
		Address:   peerAddress,
		LastSeen:  time.Time{}, // Not verified by local node yet [v1.0.10]
		NetworkID: p.getNetworkIDLocked(),
	}
	p.rebuildPeersListLocked()
	if p.DHT != nil {
		p.DHT.Update(peerAddress)
	}
	p.Lock.Unlock()

	if fn := getPeerStoreMutationHook(); fn != nil {
		fn("AddPeer", peerAddress)
	}

	if !persist {
		return true, nil
	}
	if err := p.savePeersLocked(); err != nil {
		p.Lock.Lock()
		delete(p.newPeers, peerAddress)
		p.rebuildPeersListLocked()
		p.Lock.Unlock()
		return false, fmt.Errorf("failed to persist peer store on AddPeer for %s: %w", peerAddress, err)
	}

	return true, nil
}

// GetPeers returns a copy of known peer addresses
func (p *PeerServer) GetPeers() []string {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	peersCopy := make([]string, len(p.Peers))
	copy(peersCopy, p.Peers)
	return peersCopy
}

// GetDialablePeers returns canonical normalized endpoints (ip:port) suitable for outbound dialing
// and TOFU pinning, falling back to p.Peers when direct unit tests populate Peers manually.
func (p *PeerServer) GetDialablePeers() []string {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	if len(p.dialablePeers) > 0 {
		out := make([]string, len(p.dialablePeers))
		copy(out, p.dialablePeers)
		return out
	}
	peersCopy := make([]string, len(p.Peers))
	copy(peersCopy, p.Peers)
	return peersCopy
}

// GetPeersActive returns the number of active, handshaked, deduplicated P2P peer sessions [L4-8, v1.0.6]
func (p *PeerServer) GetPeersActive() int {
	if p == nil {
		return 0
	}
	return len(p.GetActivePeerEndpoints())
}

// GetActivePeerEndpoints returns deduplicated remote display addresses of all currently active P2P sessions [v1.0.6]
func (p *PeerServer) GetActivePeerEndpoints() []string {
	if p == nil {
		return nil
	}
	type rawSession struct {
		addr string
		fp   string
	}
	var raw []rawSession

	p.outboundMu.Lock()
	for addr, sess := range p.outboundSessions {
		if sess != nil && !sess.isClosed() && sess.handshakeValidated.Load() {
			raw = append(raw, rawSession{addr: addr, fp: extractCertPubkeyFingerprint(sess.conn)})
		}
	}
	p.outboundMu.Unlock()

	p.inboundSessionsMu.RLock()
	for conn, remoteAddr := range p.activeInboundConns {
		raw = append(raw, rawSession{addr: remoteAddr, fp: extractCertPubkeyFingerprint(conn)})
	}
	p.inboundSessionsMu.RUnlock()

	seen := make(map[string]struct{}, len(raw))
	seenDisplay := make(map[string]struct{}, len(raw))
	var result []string
	for _, s := range raw {
		canonID := p.getCanonicalPeerID(s.addr, s.fp)
		if _, exists := seen[canonID]; !exists {
			seen[canonID] = struct{}{}
			displayAddr := p.getDisplayAddress(s.addr)
			if _, taken := seenDisplay[displayAddr]; taken {
				displayAddr = normalizePeerEndpoint(s.addr)
			}
			seenDisplay[displayAddr] = struct{}{}
			result = append(result, displayAddr)
		}
	}
	return result
}

// GetActivePeerDetails returns structured details of currently active P2P sessions [v1.0.6]
func (p *PeerServer) GetActivePeerDetails() []PeerEntry {
	if p == nil {
		return nil
	}
	type rawSession struct {
		addr string
		fp   string
	}
	var raw []rawSession

	p.outboundMu.Lock()
	for addr, sess := range p.outboundSessions {
		if sess != nil && !sess.isClosed() && sess.handshakeValidated.Load() {
			raw = append(raw, rawSession{addr: addr, fp: extractCertPubkeyFingerprint(sess.conn)})
		}
	}
	p.outboundMu.Unlock()

	p.inboundSessionsMu.RLock()
	for conn, remoteAddr := range p.activeInboundConns {
		raw = append(raw, rawSession{addr: remoteAddr, fp: extractCertPubkeyFingerprint(conn)})
	}
	p.inboundSessionsMu.RUnlock()

	seen := make(map[string]struct{}, len(raw))
	var result []PeerEntry
	for _, s := range raw {
		canonID := p.getCanonicalPeerID(s.addr, s.fp)
		if _, exists := seen[canonID]; !exists {
			seen[canonID] = struct{}{}
			result = append(result, PeerEntry{
				CanonicalID:     canonID,
				DisplayAddress:  p.getDisplayAddress(s.addr),
				Endpoint:        normalizePeerEndpoint(s.addr),
				CertFingerprint: s.fp,
				AuthMode:        peerAuthMode(s.fp),
				IsSeed:          p.isSeedEndpoint(s.addr),
				IsActive:        true,
			})
		}
	}
	return result
}

// GetPeerDetails returns structured details of all known peers [v1.0.6]
func (p *PeerServer) GetPeerDetails() []PeerEntry {
	if p == nil {
		return nil
	}
	activeSet := make(map[string]struct{})
	for _, ep := range p.GetActivePeerEndpoints() {
		activeSet[ep] = struct{}{}
	}

	type rawPeer struct {
		addr string
		fp   string
	}
	p.Lock.RLock()
	raw := make([]rawPeer, 0, len(p.triedPeers)+len(p.newPeers))
	for addr, info := range p.triedPeers {
		fp := ""
		if info != nil {
			fp = info.CertFingerprint
		}
		raw = append(raw, rawPeer{addr: addr, fp: fp})
	}
	for addr, info := range p.newPeers {
		fp := ""
		if info != nil {
			fp = info.CertFingerprint
		}
		raw = append(raw, rawPeer{addr: addr, fp: fp})
	}
	p.Lock.RUnlock()

	seen := make(map[string]struct{}, len(raw))
	var result []PeerEntry
	for _, rp := range raw {
		canonID := p.getCanonicalPeerID(rp.addr, rp.fp)
		if _, exists := seen[canonID]; !exists {
			seen[canonID] = struct{}{}
			disp := p.getDisplayAddress(rp.addr)
			_, isActive := activeSet[disp]
			result = append(result, PeerEntry{
				CanonicalID:     canonID,
				DisplayAddress:  disp,
				Endpoint:        normalizePeerEndpoint(rp.addr),
				CertFingerprint: rp.fp,
				AuthMode:        peerAuthMode(rp.fp),
				IsSeed:          p.isSeedEndpoint(rp.addr),
				IsActive:        isActive,
			})
		}
	}
	return result
}

// GetPeersSeeds returns the count of configured DNS seeds or bootstrap peers [v1.0.6]
func (p *PeerServer) GetPeersSeeds() int {
	if p == nil {
		return 0
	}
	p.seedMu.RLock()
	defer p.seedMu.RUnlock()
	return len(p.seedPeers)
}

// GetPeersCandidates returns the count of untried candidate peers waiting in the address book [v1.0.6]
func (p *PeerServer) GetPeersCandidates() int {
	if p == nil {
		return 0
	}
	p.Lock.RLock()
	defer p.Lock.RUnlock()

	seen := make(map[string]struct{})
	count := 0
	for addr, info := range p.newPeers {
		fp := ""
		if info != nil {
			fp = info.CertFingerprint
		}
		canonID := p.getCanonicalPeerID(addr, fp)
		if _, exists := seen[canonID]; !exists {
			seen[canonID] = struct{}{}
			count++
		}
	}
	return count
}

// TrackActiveConn registers an active inbound or outbound connection and returns a cleanup func [L4-8]
func (p *PeerServer) TrackActiveConn() func() {
	atomic.AddInt32(&p.ActiveConns, 1)

	var releaseOnce sync.Once

	return func() {
		releaseOnce.Do(func() {
			atomic.AddInt32(&p.ActiveConns, -1)
		})
	}
}

func (p *PeerServer) effectiveSlotLimits() (totalMax, maxIn, maxOut int) {
	p.Lock.RLock()
	totalMax = p.MaxPeers
	cfgIn := p.MaxInboundPeers
	cfgOut := p.MaxOutboundPeers
	p.Lock.RUnlock()

	if totalMax <= 0 {
		totalMax = MaxPeersDefault
	}
	if cfgIn > 0 || cfgOut > 0 {
		if cfgIn > 0 && cfgOut > 0 {
			if cfgIn+cfgOut <= totalMax {
				return totalMax, cfgIn, cfgOut
			}
			clampedOut := (totalMax * cfgOut) / (cfgIn + cfgOut)
			if clampedOut < 1 && totalMax >= 2 {
				clampedOut = 1
			}
			if clampedOut > totalMax {
				clampedOut = totalMax
			}
			return totalMax, totalMax - clampedOut, clampedOut
		}
		if cfgIn > 0 {
			if cfgIn > totalMax {
				cfgIn = totalMax
			}
			return totalMax, cfgIn, totalMax - cfgIn
		}
		if cfgOut > totalMax {
			cfgOut = totalMax
		}
		return totalMax, totalMax - cfgOut, cfgOut
	}

	if totalMax == MaxPeersDefault {
		return totalMax, MaxInboundPeersDefault, MaxOutboundPeersDefault
	}
	if totalMax == 1 {
		return 1, 1, 1
	}
	maxOut = (totalMax * MaxOutboundPeersDefault) / MaxPeersDefault
	if maxOut < 1 {
		maxOut = 1
	}
	if maxOut >= totalMax {
		maxOut = totalMax - 1
	}
	return totalMax, totalMax - maxOut, maxOut
}

func (p *PeerServer) tryReserveInboundSlot(remoteSubnet string, disableSubnetLimit bool) (func(), string, bool) {
	totalMax, maxIn, _ := p.effectiveSlotLimits()

	p.connLock.Lock()
	in := int(atomic.LoadInt32(&p.activeInbound))
	out := int(atomic.LoadInt32(&p.activeOutbound))
	if in >= maxIn || (in+out) >= totalMax {
		p.connLock.Unlock()
		return nil, "ERROR: Connection limit exceeded\n", false
	}
	if p.subnetConns == nil {
		p.subnetConns = make(map[string]int)
	}
	if !disableSubnetLimit && remoteSubnet != "127.0.0.1" && p.subnetConns[remoteSubnet] >= MaxPeersPerSubnet {
		p.connLock.Unlock()
		return nil, "ERROR: Subnet connection limit reached\n", false
	}
	p.subnetConns[remoteSubnet]++
	atomic.AddInt32(&p.activeInbound, 1)
	atomic.AddInt32(&p.ActiveConns, 1)
	p.connLock.Unlock()

	var releaseOnce sync.Once
	return func() {
		releaseOnce.Do(func() {
			p.connLock.Lock()
			if p.subnetConns != nil {
				p.subnetConns[remoteSubnet]--
				if p.subnetConns[remoteSubnet] <= 0 {
					delete(p.subnetConns, remoteSubnet)
				}
			}
			atomic.AddInt32(&p.activeInbound, -1)
			atomic.AddInt32(&p.ActiveConns, -1)
			p.connLock.Unlock()
		})
	}, "", true
}

func (p *PeerServer) tryReserveOutboundSlot() (func(), bool) {
	totalMax, _, maxOut := p.effectiveSlotLimits()

	p.connLock.Lock()
	in := int(atomic.LoadInt32(&p.activeInbound))
	out := int(atomic.LoadInt32(&p.activeOutbound))
	if out >= maxOut || (in+out) >= totalMax {
		p.connLock.Unlock()
		return nil, false
	}
	atomic.AddInt32(&p.activeOutbound, 1)
	atomic.AddInt32(&p.ActiveConns, 1)
	p.connLock.Unlock()

	var releaseOnce sync.Once
	return func() {
		releaseOnce.Do(func() {
			p.connLock.Lock()
			atomic.AddInt32(&p.activeOutbound, -1)
			atomic.AddInt32(&p.ActiveConns, -1)
			p.connLock.Unlock()
		})
	}, true
}

// FingerprintProvider allows connection wrappers or test mocks to expose TLS pubkey fingerprints
type FingerprintProvider interface {
	GetCertFingerprint() string
}

// extractCertPubkeyFingerprint extracts the SHA-256 fingerprint of the remote TLS certificate's Subject Public Key Info [F1]
func extractCertPubkeyFingerprint(conn net.Conn) string {
	if fpProvider, ok := conn.(FingerprintProvider); ok {
		return fpProvider.GetCertFingerprint()
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return ""
	}
	state := tlsConn.ConnectionState()
	if !state.HandshakeComplete {
		_ = tlsConn.Handshake()
		state = tlsConn.ConnectionState()
	}
	if len(state.PeerCertificates) == 0 {
		return ""
	}
	hash := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	return hex.EncodeToString(hash[:])
}

// VerifyOrRecordTOFU implements Trust-On-First-Use (TOFU) certificate fingerprint pinning [F1, Phase 5, P1 Final Fix].
// It acquires lifecycleLock in read mode and delegates to verifyOrRecordTOFULocked.
//
// Concurrency & Durability Guarantees:
//  1. Per-peer serialization: Concurrent first-contact attempts to the same peer wait for the initial
//     persistence transaction to complete. A concurrent caller never succeeds on an uncommitted in-memory pin.
//  2. Strict fingerprint matching: Conflicting fingerprints presented concurrently or after failure are rejected.
//  3. No silent repinning: If persistence fails for a fingerprint, alternate certificates are strictly rejected.
//  4. Fallback to unencrypted plaintext is strictly forbidden when P2PTOFU is enabled.
func (p *PeerServer) VerifyOrRecordTOFU(peerAddr string, conn net.Conn) error {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()

	return p.verifyOrRecordTOFULocked(peerAddr, conn)
}

// verifyOrRecordInboundIdentity gates an inbound TOFU session on its TLS client identity. It runs
// for every inbound session while TOFU is enabled, including sessions without a client
// certificate (empty fingerprint). It fails closed when the peer store is corrupt, when the
// network requires client certificates, or when remoteIP has pinned fingerprints and the session
// presents none of them. An anonymous session that passes stays restricted by its callers.
func (p *PeerServer) verifyOrRecordInboundIdentity(remoteIP, fingerprint string) error {
	p.Lock.RLock()
	corrupted := p.peerStoreCorrupted
	p.Lock.RUnlock()
	if corrupted {
		return errors.New("peer store is corrupt; refusing to trust inbound identity")
	}
	if fingerprint == "" && p.requiresInboundClientCert(true) {
		return errors.New("inbound TLS connection has no client certificate fingerprint")
	}
	if pins := p.pinnedInboundFingerprints(remoteIP); len(pins) > 0 {
		if fingerprint == "" {
			return fmt.Errorf("inbound peer %s has a pinned identity but presented no client certificate", remoteIP)
		}
		if _, ok := pins[strings.ToLower(fingerprint)]; !ok {
			return fmt.Errorf("inbound peer %s presented a certificate that does not match its pinned identity", remoteIP)
		}
	}
	if fingerprint == "" {
		return nil
	}

	p.inboundIdentityMu.Lock()
	defer p.inboundIdentityMu.Unlock()

	if p.inboundFingerprints == nil {
		p.inboundFingerprints = make(map[string]struct{})
	}
	if _, trusted := p.inboundFingerprints[fingerprint]; trusted {
		return nil
	}
	for len(p.inboundFingerprints) >= MaxInboundFingerprints && len(p.inboundFingerprintOrder) > 0 {
		oldest := p.inboundFingerprintOrder[0]
		p.inboundFingerprintOrder = p.inboundFingerprintOrder[1:]
		delete(p.inboundFingerprints, oldest)
	}
	p.inboundFingerprints[fingerprint] = struct{}{}
	p.inboundFingerprintOrder = append(p.inboundFingerprintOrder, fingerprint)
	return nil
}

// verifyOrRecordTOFULocked performs the core TOFU verification, in-memory staging, and durable save transaction.
// Precondition: Caller MUST already hold p.lifecycleLock (RLock or Lock). This avoids recursive RLock acquisitions
// on sync.RWMutex which could deadlock when a writer (e.g. SetDataDir/SetNetworkID) is waiting.
func (p *PeerServer) verifyOrRecordTOFULocked(peerAddr string, conn net.Conn) error {
	p.Lock.RLock()
	p2pTOFU := p.P2PTOFU
	p.Lock.RUnlock()
	if !p2pTOFU {
		return nil // Plaintext or unverified mode explicitly configured
	}

	normAddr := normalizePeerEndpoint(peerAddr)
	if normAddr == "" {
		normAddr = strings.TrimSpace(peerAddr)
	}
	fp := strings.ToLower(strings.TrimSpace(extractCertPubkeyFingerprint(conn)))
	if fp == "" {
		return fmt.Errorf("P2P TOFU fail-closed: peer %s connection lacks valid TLS certificate fingerprint", peerAddr)
	}
	if err := p.checkSeedPin(normAddr, fp); err != nil {
		return err
	}

	p.tofuLock.Lock()

	// 1. Never permit an alternate cert to be silently repinned after a failed save
	if failedFP, hasFailed := p.failedPins[normAddr]; hasFailed {
		if !strings.EqualFold(fp, failedFP) {
			p.tofuLock.Unlock()
			return fmt.Errorf("P2P TOFU fail-closed: peer %s previously failed persistence with fingerprint %s; certificate fingerprint mismatch (refusing alternate %s)", peerAddr, failedFP, fp)
		}
	}

	// 2. Wait for any concurrent in-flight first-contact persistence transaction
	for {
		pending, inFlight := p.pendingTOFU[normAddr]
		if !inFlight {
			break
		}
		// Conflicting fingerprint while another is pending
		if !strings.EqualFold(pending.fp, fp) {
			p.tofuLock.Unlock()
			return fmt.Errorf("P2P TOFU fail-closed: peer %s presented conflicting fingerprint %s while %s is pending (certificate fingerprint mismatch)", peerAddr, fp, pending.fp)
		}

		// Same fingerprint pending: wait for durable commit
		doneChan := pending.done
		p.tofuLock.Unlock()
		<-doneChan

		p.tofuLock.Lock()
		if pending.err != nil {
			p.tofuLock.Unlock()
			return fmt.Errorf("P2P TOFU fail-closed: first-contact persistence for peer %s failed: %w", peerAddr, pending.err)
		}
	}

	// 3. Check if peer is already durably pinned in tofuPins, triedPeers, or newPeers
	p.Lock.RLock()
	pinnedFP := p.lookupTOFUPinLocked(normAddr)
	if pinnedFP == "" && peerAddr != normAddr {
		pinnedFP = p.lookupTOFUPinLocked(peerAddr)
	}
	_, inPinTable := p.tofuPins[normAddr]
	inTried := (p.triedPeers[normAddr] != nil && p.triedPeers[normAddr].CertFingerprint != "") ||
		(peerAddr != normAddr && p.triedPeers[peerAddr] != nil && p.triedPeers[peerAddr].CertFingerprint != "")
	p.Lock.RUnlock()

	if pinnedFP != "" {
		if !strings.EqualFold(pinnedFP, fp) {
			p.tofuLock.Unlock()
			return fmt.Errorf("P2P TOFU verification failed for peer %s: certificate fingerprint mismatch (pinned %s, got %s)", peerAddr, pinnedFP, fp)
		}
		if inTried || inPinTable {
			p.tofuLock.Unlock()
			p.Lock.Lock()
			p.recordTOFUPinLocked(normAddr, fp)
			now := time.Now()
			if info := p.triedPeers[normAddr]; info != nil {
				info.LastSeen = now
			}
			if peerAddr != normAddr {
				if info := p.triedPeers[peerAddr]; info != nil {
					info.LastSeen = now
				}
			}
			p.Lock.Unlock()
			return nil
		}
	}

	// 4. Fail-closed gate: if peer store is corrupt, refuse to pin
	if p.IsPeerStoreCorrupted() {
		p.tofuLock.Unlock()
		return fmt.Errorf("P2P TOFU fail-closed: peer store is in corrupt state; refusing to bootstrap or re-pin certificate for %s until store is restored", peerAddr)
	}

	// 5. Register pending pin so concurrent callers wait on this durable persistence transaction
	currentPending := &pendingPin{
		fp:   fp,
		done: make(chan struct{}),
	}
	if p.pendingTOFU == nil {
		p.pendingTOFU = make(map[string]*pendingPin)
	}
	p.pendingTOFU[normAddr] = currentPending
	p.tofuLock.Unlock()

	var saveErr error
	defer func() {
		p.tofuLock.Lock()
		currentPending.err = saveErr
		close(currentPending.done)
		delete(p.pendingTOFU, normAddr)
		if saveErr != nil {
			if p.failedPins == nil {
				p.failedPins = make(map[string]string)
			}
			p.failedPins[normAddr] = fp
		} else {
			if p.failedPins != nil {
				delete(p.failedPins, normAddr)
			}
		}
		p.tofuLock.Unlock()
	}()

	p.savePeersLock.Lock()
	defer p.savePeersLock.Unlock()

	// Stage in memory under p.Lock
	p.Lock.Lock()
	if !p.admitAddressLocked(normAddr, true) {
		// The connection may be used, but the peer is not remembered: a pin outside the address book
		// limits would let one operator fill the book by presenting many addresses.
		p.Lock.Unlock()
		return nil
	}
	if _, known := p.tofuPins[normAddr]; !known && len(p.tofuPins) >= maxTOFUPins {
		p.Lock.Unlock()
		saveErr = fmt.Errorf("P2P TOFU fail-closed: pin table at capacity (%d); refusing to store new fingerprint for %s", maxTOFUPins, peerAddr)
		return saveErr
	}
	var oldTriedCopy *PeerInfo
	if pi := p.triedPeers[normAddr]; pi != nil {
		cp := *pi
		oldTriedCopy = &cp
	}
	var oldNewCopy *PeerInfo
	if p.newPeers != nil {
		if pi := p.newPeers[normAddr]; pi != nil {
			cp := *pi
			oldNewCopy = &cp
		} else if peerAddr != normAddr {
			if pi := p.newPeers[peerAddr]; pi != nil {
				cp := *pi
				oldNewCopy = &cp
			}
		}
	}
	oldPin, hadOldPin := p.tofuPins[normAddr]

	existingSeedHost := ""
	if oldTriedCopy != nil {
		existingSeedHost = oldTriedCopy.SeedHost
	}
	if existingSeedHost == "" && oldNewCopy != nil {
		existingSeedHost = oldNewCopy.SeedHost
	}
	if existingSeedHost == "" {
		if h, _, err := net.SplitHostPort(normAddr); err == nil && parseIPWithoutZone(h) == nil {
			existingSeedHost = normAddr
		}
	}

	if p.triedPeers == nil {
		p.triedPeers = make(map[string]*PeerInfo)
	}
	p.triedPeers[normAddr] = &PeerInfo{
		Address:         normAddr,
		SeedHost:        existingSeedHost,
		LastSeen:        time.Now(),
		NetworkID:       p.getNetworkIDLocked(),
		CertFingerprint: fp,
	}
	p.recordTOFUPinLocked(normAddr, fp)
	if p.newPeers != nil {
		delete(p.newPeers, normAddr)
		if peerAddr != normAddr {
			delete(p.newPeers, peerAddr)
		}
	}
	p.rebuildPeersListLocked()
	p.Lock.Unlock()

	if tofuPreSaveHook != nil {
		tofuPreSaveHook(peerAddr)
	}

	// Perform durable persistence
	saveErr = p.savePeersLocked()
	if saveErr != nil {
		// Roll back in-memory state on persistence failure
		p.Lock.Lock()
		if oldTriedCopy != nil {
			p.triedPeers[normAddr] = oldTriedCopy
		} else {
			delete(p.triedPeers, normAddr)
		}
		if oldNewCopy != nil {
			if p.newPeers == nil {
				p.newPeers = make(map[string]*PeerInfo)
			}
			p.newPeers[normAddr] = oldNewCopy
		} else {
			delete(p.newPeers, normAddr)
		}
		if hadOldPin {
			p.tofuPins[normAddr] = oldPin
		} else {
			delete(p.tofuPins, normAddr)
		}
		p.rebuildPeersListLocked()
		p.Lock.Unlock()

		return fmt.Errorf("P2P TOFU fail-closed: failed to persist certificate fingerprint for peer %s: %w", peerAddr, saveErr)
	}

	return nil
}

// IsPeerStoreCorrupted returns true if the peer store failed to load due to malformed data [Follow-up Point 4]
func (p *PeerServer) IsPeerStoreCorrupted() bool {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	return p.peerStoreCorrupted
}

// DialPeer establishes an outbound connection to a peer address and reserves an outbound slot in ActiveConns [L4-8, Phase 5, P1 Final Fix].
// Configuration is snapshotted under lifecycleLock.RLock(), the network dial runs outside lifecycleLock
// with cancellation bound to the active cycle's quitChan, and lifecycleLock.RLock() is reacquired for
// post-dial TOFU verification and durable persistence.
func (p *PeerServer) DialPeer(peerAddress string, timeout time.Duration) (net.Conn, func(), error) {
	if p.isPeerBanned(peerAddress) {
		return nil, nil, errPeerBanned
	}

	p.lifecycleLock.RLock()
	if p.state == ServerStateStopping {
		p.lifecycleLock.RUnlock()
		return nil, nil, errors.New("P2P server is stopping")
	}
	cycle := p.activeCycle
	var quitCh <-chan struct{}
	if cycle != nil {
		quitCh = cycle.quitChan
	}
	netID := p.GetNetworkID()
	localMainnet := p.IsLocalMainnet()
	dataDir := p.DataDir

	p.Lock.RLock()
	if p.peerStoreInitErr != nil {
		err := p.peerStoreInitErr
		p.Lock.RUnlock()
		p.lifecycleLock.RUnlock()
		return nil, nil, fmt.Errorf("P2P TOFU fail-closed: peer store init error: %w", err)
	}
	if p.peerStoreCorrupted && p.P2PTOFU {
		p.Lock.RUnlock()
		p.lifecycleLock.RUnlock()
		return nil, nil, errors.New("P2P TOFU fail-closed: peer store is in corrupt state")
	}
	requireTLS := p.RequireTLS
	p2pTOFU := p.P2PTOFU
	storePath := p.peerStorePath
	tlsCfg := p.tlsConfig
	p.Lock.RUnlock()
	p.lifecycleLock.RUnlock()

	if localMainnet {
		if err := ValidateLoopbackAddress(peerAddress); err != nil {
			return nil, nil, fmt.Errorf("local mainnet mode strictly prohibits outbound connection to non-loopback peer %q: %w", peerAddress, err)
		}
	}

	dialCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if quitCh != nil {
		select {
		case <-quitCh:
			return nil, nil, errors.New("P2P server is stopping")
		default:
		}
		go func() {
			select {
			case <-quitCh:
				cancel()
			case <-dialCtx.Done():
			}
		}()
	}

	releaseSlot, ok := p.tryReserveOutboundSlot()
	if !ok {
		for attempt := 0; attempt < 2; attempt++ {
			if !p.evictIdleOutboundSession(peerAddress) {
				break
			}
			releaseSlot, ok = p.tryReserveOutboundSlot()
			if ok {
				break
			}
		}
		if !ok {
			return nil, nil, errOutboundLimitExceeded
		}
	}

	allowPlaintext := !requireTLS && !p2pTOFU && !IsStrictTLS()
	var clientIdentity *tls.Certificate
	if tlsCfg != nil && len(tlsCfg.Certificates) > 0 {
		clientIdentity = &tlsCfg.Certificates[0]
	}
	conn, isTLS, err := dialEncryptedWithFallbackForNetworkContext(dialCtx, netID, peerAddress, timeout, allowPlaintext, clientIdentity)
	if err != nil {
		releaseSlot()
		return nil, nil, err
	}
	if requireTLS || p2pTOFU {
		if !isTLS {
			_ = conn.Close()
			releaseSlot()
			return nil, nil, fmt.Errorf("P2P TOFU fail-closed: unencrypted plaintext connection to %s rejected when TOFU or TLS is active", peerAddress)
		}
	}

	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()

	if p.state == ServerStateStopping || (cycle != nil && p.activeCycle != cycle) || p.GetNetworkID() != netID || p.DataDir != dataDir {
		_ = conn.Close()
		releaseSlot()
		return nil, nil, errors.New("P2P server state changed during dial")
	}
	p.Lock.RLock()
	curStorePath := p.peerStorePath
	p.Lock.RUnlock()
	if curStorePath != storePath {
		_ = conn.Close()
		releaseSlot()
		return nil, nil, errors.New("P2P peer store changed during dial")
	}

	if dialPreTOFUHook != nil {
		dialPreTOFUHook(peerAddress)
	}

	if p2pTOFU {
		// Call verifyOrRecordTOFULocked which assumes lifecycleLock is ALREADY held by caller.
		// This avoids nested/recursive RLock calls that could deadlock when a writer is waiting.
		if err := p.verifyOrRecordTOFULocked(peerAddress, conn); err != nil {
			_ = conn.Close()
			releaseSlot()
			return nil, nil, err
		}
	}

	return conn, releaseSlot, nil
}

func expectedResponseType(reqType string) string {
	switch reqType {
	case "GET_HEIGHT":
		return "HEIGHT_RESPONSE"
	case "GET_BLOCK_RANGE":
		return "BLOCK_RANGE_RESPONSE"
	case "GET_FORKPOINT":
		return "FORKPOINT_RESPONSE"
	case "GET_MEMPOOL":
		return "MEMPOOL_RESPONSE"
	case "GET_PEERS":
		return "PEERS_LIST"
	case "DHT_PING":
		return "DHT_PONG"
	case "DHT_FIND_NODE":
		return "DHT_NODES"
	default:
		return ""
	}
}

func isStandardRPCResponseType(respType string) bool {
	switch respType {
	case "HEIGHT_RESPONSE", "BLOCK_RANGE_RESPONSE", "FORKPOINT_RESPONSE", "MEMPOOL_RESPONSE", "PEERS_LIST", "DHT_PONG", "DHT_NODES":
		return true
	default:
		return false
	}
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// QueryPeer sends a P2P request over a persistent session, validates the response network, and waits for the response.
func (p *PeerServer) QueryPeer(
	peerAddress string,
	msg Message,
	timeout time.Duration,
) (*Message, error) {
	expectedNetID := msg.NetworkID
	if expectedNetID == "" {
		expectedNetID = p.GetNetworkID()
		msg.NetworkID = expectedNetID
	}

	msgData, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}

	session, reused, err := p.getOrCreateOutboundSessionWithStatus(peerAddress, timeout)
	if err != nil {
		return nil, err
	}

	line, err := session.roundTrip(msgData, timeout)
	if errors.Is(err, errSessionClosed) {
		// Session was closed by a prior concurrent caller before our request was ever written.
		p.dropOutboundSession(peerAddress, session)
		session, reused, err = p.getOrCreateOutboundSessionWithStatus(peerAddress, timeout)
		if err != nil {
			return nil, err
		}
		line, err = session.roundTrip(msgData, timeout)
	}
	if err != nil && reused && !p.isShuttingDown() && !isTimeoutError(err) && expectedResponseType(msg.Type) != "" && msg.Type != "DHT_PING" {
		// A reused persistent socket may have closed remotely (idle timeout, NAT expiry, restart);
		// reopen one fresh TOFU-verified session transparently for idempotent read RPCs.
		p.dropOutboundSession(peerAddress, session)
		session, _, err = p.getOrCreateOutboundSessionWithStatus(peerAddress, timeout)
		if err != nil {
			return nil, err
		}
		line, err = session.roundTrip(msgData, timeout)
	}
	if err != nil {
		debugLogf(
			"[P2P][SESSION] roundTrip failed peer=%s err=%v active=%d",
			peerAddress,
			err,
			p.GetPeersActive(),
		)
		p.dropOutboundSession(peerAddress, session)

		// Skip TOFU re-dial probe on shutdown or timeout errors to avoid doubling wait on dead peers.
		// Next request opens a fresh TOFU-verified DialPeer session automatically; unexpected EOF/resets still probe.
		if p.isShuttingDown() || isTimeoutError(err) {
			return nil, err
		}

		probeTimeout := timeout
		if probeTimeout <= 0 || probeTimeout > 2*time.Second {
			probeTimeout = 2 * time.Second
		}

		// Reconnect briefly to verify TLS and the stored TOFU fingerprint, then close immediately
		// so un-handshaked idle sockets do not remain pooled until remote handshake timeout.
		probeConn, probeRelease, probeErr := p.DialPeer(peerAddress, probeTimeout)
		if probeErr != nil {
			return nil, probeErr
		}
		if probeConn != nil {
			_ = probeConn.Close()
		}
		if probeRelease != nil {
			probeRelease()
		}

		// The peer's identity was valid; preserve the original transport error.
		return nil, err
	}

	var resp Message
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &resp); err != nil {
		debugLogf(
			"[P2P][SESSION] invalid response peer=%s err=%v active=%d",
			peerAddress,
			err,
			p.GetPeersActive(),
		)
		p.dropOutboundSession(peerAddress, session)
		return nil, err
	}

	// Drain stale buffered RPC responses if an earlier RPC left a known response type in the stream.
	expType := expectedResponseType(msg.Type)
	for attempt := 0; expType != "" && resp.Type != expType && isStandardRPCResponseType(resp.Type) && attempt < 2; attempt++ {
		nextLine, nextErr := session.readNextLine(timeout)
		if nextErr != nil {
			p.dropOutboundSession(peerAddress, session)
			break
		}
		var nextResp Message
		if json.Unmarshal([]byte(strings.TrimSpace(nextLine)), &nextResp) != nil {
			p.dropOutboundSession(peerAddress, session)
			break
		}
		resp = nextResp
	}

	if resp.NetworkID != expectedNetID {
		debugLogf(
			"[P2P][SESSION] network ID mismatch peer=%s expected=%s got=%s active=%d",
			peerAddress,
			expectedNetID,
			resp.NetworkID,
			p.GetPeersActive(),
		)
		p.dropOutboundSession(peerAddress, session)
		return nil, fmt.Errorf(
			"network ID mismatch: expected %s, got %s",
			expectedNetID,
			resp.NetworkID,
		)
	}
	if expType != "" && resp.Type != expType {
		p.dropOutboundSession(peerAddress, session)
		return nil, fmt.Errorf("unexpected response type from %s: got %q, want %q", peerAddress, resp.Type, expType)
	}
	if msg.Type == "GET_HEIGHT" {
		payload, err := resp.PayloadBytes()
		if err != nil {
			p.dropOutboundSession(peerAddress, session)
			return nil, fmt.Errorf("invalid height response payload from %s: %w", peerAddress, err)
		}
		var height HeightResponse
		if err := json.Unmarshal(payload, &height); err != nil {
			p.dropOutboundSession(peerAddress, session)
			return nil, fmt.Errorf("invalid height response payload from %s: %w", peerAddress, err)
		}
		hashBytes, hashErr := hex.DecodeString(height.LatestHash)
		chainwork, chainworkOK := parsePeerChainwork(height.Chainwork)
		if height.Height < 0 || hashErr != nil || len(hashBytes) != 32 || !chainworkOK || chainwork.Sign() <= 0 {
			p.dropOutboundSession(peerAddress, session)
			return nil, fmt.Errorf("invalid height response fields from %s", peerAddress)
		}
		session.handshakeValidated.Store(true)
	}

	if msg.Type != "DHT_PING" {
		session.touchApp()
	}

	return &resp, nil
}

// SendMessage sends a message to a peer over a persistent P2P session.
func (p *PeerServer) SendMessage(
	peerAddress string,
	msg Message,
) error {
	if msg.NetworkID == "" {
		msg.NetworkID = p.GetNetworkID()
	}

	// If msg.Type is a query type that causes HandleConnection to write back a response,
	// use QueryPeer so the response line is consumed and never desynchronizes the session stream.
	if expectedResponseType(msg.Type) != "" {
		_, err := p.QueryPeer(peerAddress, msg, 5*time.Second)
		return err
	}

	msgData, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	session, reused, err := p.getOrCreateOutboundSessionWithStatus(
		peerAddress,
		4*time.Second,
	)
	if err != nil {
		return err
	}

	if err := session.send(msgData, 5*time.Second); err != nil {
		p.dropOutboundSession(peerAddress, session)
		if (!reused && !errors.Is(err, errSessionClosed)) || p.isShuttingDown() {
			return err
		}
		freshSession, _, dialErr := p.getOrCreateOutboundSessionWithStatus(peerAddress, 4*time.Second)
		if dialErr != nil {
			return dialErr
		}
		if sendErr := freshSession.send(msgData, 5*time.Second); sendErr != nil {
			p.dropOutboundSession(peerAddress, freshSession)
			return sendErr
		}
		freshSession.touchApp()
		return nil
	}

	session.touchApp()
	return nil
}

func (p *PeerServer) startPeerSessionHeartbeat(cycle *serverCycle) {
	defer cycle.wg.Done()

	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()

	sem := make(chan struct{}, MaxSyncConcurrency)

	for {
		select {
		case <-cycle.quitChan:
			return

		case <-ticker.C:
			addresses := p.outboundSessionAddresses(cycle)

			for _, address := range addresses {
				select {
				case <-cycle.quitChan:
					return
				default:
				}

				sess := p.getExistingOutboundSession(address)
				if sess == nil || sess.isClosed() {
					continue
				}
				// Only ping sessions that have been idle for >= 10s to minimize heartbeat traffic & log noise.
				if time.Since(sess.lastActivity()) < 10*time.Second {
					continue
				}

				done, admitted := p.registerOutboundWork()
				if !admitted {
					return
				}
				go func(targetAddr string, targetSess *outboundPeerSession, doneFunc func()) {
					defer doneFunc()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-cycle.quitChan:
						return
					}

					if targetSess.isClosed() || p.getExistingOutboundSession(targetAddr) != targetSess {
						return
					}
					response, err := p.QueryPeer(
						targetAddr,
						Message{
							NetworkID: p.GetNetworkID(),
							Type:      "DHT_PING",
						},
						5*time.Second,
					)
					if err != nil || response.Type != "DHT_PONG" {
						p.dropOutboundSession(
							targetAddr,
							targetSess,
						)
						return
					}
				}(address, sess, done)
			}
		}
	}
}

// startRuntimeMapGCWorker periodically sweeps expired and excess entries across runtime maps.
func (p *PeerServer) startRuntimeMapGCWorker(cycle *serverCycle) {
	defer cycle.wg.Done()

	ticker := time.NewTicker(runtimeMapGCInterval)
	defer ticker.Stop()

	for {
		select {
		case <-cycle.quitChan:
			return
		case <-ticker.C:
			p.pruneStaleRuntimeMaps()
		}
	}
}

// pruneStaleRuntimeMaps reclaims expired entries and enforces hard caps across runtime maps.
// It acquires one lock at a time to eliminate cross-lock deadlock hazards; the only nesting is the
// leaf seenLock under orphanLock in step 5.
func (p *PeerServer) pruneStaleRuntimeMaps() {
	if p == nil {
		return
	}
	now := time.Now()

	// 0. whitelist.json hot reload. Runs before step 1 and outside banLock: loadWhitelist takes
	// whitelistLock and then banLock on its own.
	p.reloadWhitelistIfChanged()

	// 1. Ban & rate-limiting state (banLock)
	p.banLock.Lock()
	p.pruneBannedIPsLocked(now)
	p.pruneSkewStrikesLocked(now)
	p.pruneRateTrackersLocked(now, maxRateTrackers)
	p.pruneHandshakeTrackersLocked(now)
	p.pruneBanScoresLocked(now)
	p.banLock.Unlock()

	// 2. Deduplication, negative block cache & sync cooldown state (seenLock)
	p.seenLock.Lock()
	for host, last := range p.syncCooldowns {
		if now.Sub(last) >= syncCooldownTTL {
			delete(p.syncCooldowns, host)
		}
	}
	for h, ts := range p.seenTxs {
		if now.Sub(ts) > seenTxTTL {
			delete(p.seenTxs, h)
		}
	}
	if len(p.seenTxs) > maxSeenTxs {
		evictOldestTimeMapEntries(p.seenTxs, maxSeenTxs)
	}
	for h, ts := range p.seenBlks {
		if now.Sub(ts) > seenBlkTTL {
			delete(p.seenBlks, h)
		}
	}
	if len(p.seenBlks) > maxSeenBlks {
		evictOldestTimeMapEntries(p.seenBlks, maxSeenBlks)
	}
	for h, exp := range p.negativeBlks {
		if now.After(exp) {
			delete(p.negativeBlks, h)
		}
	}
	p.seenLock.Unlock()

	// 3. Peer reachability & self-announce cooldown state (reachabilityMu)
	p.reachabilityMu.Lock()
	for target, last := range p.announcedPeers {
		if now.Sub(last) >= SelfAnnounceInterval {
			delete(p.announcedPeers, target)
		}
	}
	for key, exp := range p.unreachablePeers {
		if now.After(exp) {
			delete(p.unreachablePeers, key)
		}
	}
	p.pruneInboundProbeBudgetsLocked(now)
	p.reachabilityMu.Unlock()

	// 4. Transaction relay attempt claims and send schedules (relayLock)
	p.relayLock.Lock()
	p.pruneRelayedTxsLocked(now, maxRelayedTxs)
	for peer, end := range p.txSendSchedule {
		if !end.After(now) {
			delete(p.txSendSchedule, peer)
		}
	}
	p.relayLock.Unlock()

	// 5. Orphan block and transaction buffers (orphanLock, with seenLock nested for dropped txs)
	p.orphanLock.Lock()
	p.pruneOrphanBlocksLocked(now)
	p.pruneOrphanTxsLocked(now)
	p.orphanLock.Unlock()

	// 6. Fork-push staging sessions (pushSessionsMu)
	p.pushSessionsMu.Lock()
	p.cleanupExpiredPushSessionsLocked()
	p.pushSessionsMu.Unlock()

	// 7. Fork-push cooldowns (pushCooldownMu)
	p.pushCooldownMu.Lock()
	p.prunePushCooldownsLocked(now)
	p.pushCooldownMu.Unlock()

	// 8. Deferred peer store metadata writes
	p.flushDirtyPeersIfDue(now)
}

func (p *PeerServer) getExistingOutboundSession(
	peerAddress string,
) *outboundPeerSession {
	p.outboundMu.Lock()
	defer p.outboundMu.Unlock()

	return p.outboundSessions[peerAddress]
}

// registerOutboundWork attempts to register an outbound asynchronous operation with the
// currently active server cycle.
//
// Concurrency & Lifecycle Guarantee [FIX-05, v1.0.6]:
// Checks p.state under p.lifecycleLock (read mode).
// If the server is in ServerStateRunning and an active cycle exists with an open quit channel,
// it increments cycle.wg and returns a cleanup callback and admitted=true.
// If the server is stopped, stopping, starting, or shutting down, it returns a no-op cleanup
// and admitted=false. This prevents any goroutines from being scheduled during teardown and
// eliminates WaitGroup concurrent Add/Wait panics.
func (p *PeerServer) registerOutboundWork() (done func(), admitted bool) {
	p.lifecycleLock.RLock()
	defer p.lifecycleLock.RUnlock()

	if p.state == ServerStateStopping {
		return func() {}, false
	}
	if p.activeCycle == nil {
		return func() {}, true
	}
	if p.state != ServerStateRunning {
		return func() {}, false
	}

	cycle := p.activeCycle
	select {
	case <-cycle.quitChan:
		return func() {}, false
	default:
	}

	cycle.wg.Add(1)
	return func() {
		cycle.wg.Done()
	}, true
}

// BroadcastBlock broadcasts a block to the specified peers using this PeerServer's TOFU transport [P1-A, v1.0.6]
func (p *PeerServer) BroadcastBlock(peerAddresses []string, block core.Block) {
	if p.isShuttingDown() || len(peerAddresses) == 0 {
		return
	}
	msg := Message{
		NetworkID: p.GetNetworkID(),
		Type:      "NEW_BLOCK",
		Payload:   block,
	}
	p.relayFanOut(peerAddresses, func(target string) {
		if err := p.SendMessage(target, msg); err == nil {
			fmt.Printf("[P2P] Broadcasted block #%d to peer %s\n", block.Index, target)
		}
	}, nil)
}

// BroadcastTransaction broadcasts a transaction to the specified peers using this PeerServer's TOFU transport [P1-A, v1.0.6]
func (p *PeerServer) BroadcastTransaction(peerAddresses []string, tx core.Transaction) {
	if p.isShuttingDown() || len(peerAddresses) == 0 {
		return
	}
	msg := Message{
		NetworkID: p.GetNetworkID(),
		Type:      "NEW_TX",
		Payload:   tx,
	}
	p.relayFanOut(peerAddresses, func(target string) {
		_ = p.sendTransaction(target, msg)
	}, nil)
}

// GetPeersKnown returns the number of known peers in the address book [L4-8]
func (p *PeerServer) GetPeersKnown() int {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	return len(p.Peers)
}

// RelayBlock relays a newly accepted block to all connected peers except sender [v1.0.6]
func (p *PeerServer) RelayBlock(block core.Block, senderAddr string) {
	if p.isShuttingDown() {
		return
	}
	p.isBlockSeenOrMark(block.Hash)
	peers, _ := p.relayTargets()
	var targets []string
	for _, peer := range peers {
		if !isSamePeerOrHost(peer, senderAddr) && !p.areEndpointsEquivalent(peer, senderAddr) {
			targets = append(targets, peer)
		}
	}
	msg := Message{NetworkID: p.GetNetworkID(), Type: "NEW_BLOCK", Payload: block}
	p.relayFanOut(targets, func(target string) {
		_ = p.SendMessage(target, msg)
	}, nil)
}

// SyncMempool queries connected peers for their unconfirmed transactions to prevent mempool fragmentation [BIP-35]
func (p *PeerServer) SyncMempool() {
	if p.Blockchain == nil || p.isShuttingDown() {
		return
	}
	// Only peers that answered us before are asked: an untested address-book entry can take the
	// full query timeout, and transactions from other peers still arrive through relay.
	peers, _ := p.relayTargets()
	if len(peers) == 0 {
		return
	}

	quitCh := p.activeCycleQuitChan()
	sem := make(chan struct{}, maxConcurrentMempoolQueries)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, peer := range peers {
		select {
		case sem <- struct{}{}:
		case <-quitCh:
			return
		}
		if p.isShuttingDown() {
			<-sem
			return
		}
		wg.Add(1)
		go func(peer string) {
			defer func() {
				<-sem
				wg.Done()
			}()
			resp, err := p.QueryPeer(peer, Message{NetworkID: p.GetNetworkID(), Type: "GET_MEMPOOL"}, 3*time.Second)
			if err == nil && resp != nil && resp.Type == "MEMPOOL_RESPONSE" {
				b, payloadErr := resp.PayloadBytes()
				if payloadErr != nil {
					return
				}
				if txList, err := decodeJSONArrayPrefix[core.Transaction](b, maxMempoolResponseTxs); err == nil {
					for _, tx := range txList {
						if p.isShuttingDown() || p.isPeerBanned(peer) {
							return
						}
						p.ProcessIncomingTx(tx, peer)
					}
				}
			}
		}(peer)
	}
}

// RebroadcastMempool periodically redistributes unmined local mempool transactions to peers
// using per-(tx, peer) deduplication and bounded worker concurrency.
func (p *PeerServer) RebroadcastMempool() {
	if p.Blockchain == nil || p.isShuttingDown() {
		return
	}
	p.Blockchain.Lock.RLock()
	mpLen := len(p.Blockchain.Mempool)
	if mpLen == 0 {
		p.Blockchain.Lock.RUnlock()
		return
	}
	// Each round continues where the previous one stopped, so a mempool larger than one round is
	// covered completely instead of offering only its first transactions.
	count := min(mpLen, maxRebroadcastTxsPerCycle)
	p.rebroadcastMu.Lock()
	start := p.rebroadcastOffset % mpLen
	p.rebroadcastOffset = (start + count) % mpLen
	p.rebroadcastMu.Unlock()
	mempoolCopy := make([]core.Transaction, 0, count)
	for i := range count {
		mempoolCopy = append(mempoolCopy, p.Blockchain.Mempool[(start+i)%mpLen])
	}
	p.Blockchain.Lock.RUnlock()

	peers, _ := p.relayTargets()
	if len(peers) == 0 {
		return
	}

	txHashes := make([]string, len(mempoolCopy))
	for i := range mempoolCopy {
		txHashes[i] = mempoolCopy[i].HashHex()
	}

	// One worker per peer sends in mempool order, so consecutive transactions of a sender arrive in
	// nonce order and the wait between two sends does not hold up the other peers.
	quitCh := p.activeCycleQuitChan()
	sem := make(chan struct{}, maxConcurrentRelaySends)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, peer := range peers {
		select {
		case sem <- struct{}{}:
		case <-quitCh:
			return
		}
		wg.Add(1)
		if !p.goTracked(func() {
			defer func() {
				<-sem
				wg.Done()
			}()
			p.rebroadcastTo(peer, mempoolCopy, txHashes)
		}) {
			<-sem
			wg.Done()
			return
		}
	}
}

// RelayTransaction relays a transaction asynchronously to eligible peers [v1.0.6].
func (p *PeerServer) RelayTransaction(
	tx core.Transaction,
	senderAddr string,
) {
	if p.isShuttingDown() {
		return
	}
	txHash := tx.HashHex()

	// Claim every eligible peer first; a claim is released again if its send fails or is
	// skipped by shutdown, so the transaction can be relayed to that peer later.
	claims := make(map[string]time.Time)
	var targets []string
	peers, _ := p.relayTargets()
	for _, peer := range peers {
		if p.isShuttingDown() {
			break
		}
		if isSamePeerOrHost(peer, senderAddr) {
			continue
		}
		claimTime, claimed := p.claimTxRelay(txHash, peer)
		if !claimed {
			continue
		}
		claims[peer] = claimTime
		targets = append(targets, peer)
	}
	if p.isShuttingDown() {
		for _, target := range targets {
			p.releaseTxRelay(txHash, target, claims[target])
		}
		return
	}

	msg := Message{NetworkID: p.GetNetworkID(), Type: "NEW_TX", Payload: tx}
	release := func(target string) { p.releaseTxRelay(txHash, target, claims[target]) }
	p.relayFanOut(targets, func(target string) {
		if p.isShuttingDown() {
			release(target)
			return
		}
		if err := p.sendTransaction(target, msg); err != nil {
			core.LogDebug(core.LogCategoryNet, "Failed to relay transaction %s to peer %s: %v", txHash, target, err)
			release(target)
			return
		}
		core.LogDebug(core.LogCategoryNet, "Relay sent: tx=%s peer=%s", txHash, target)
	}, release)
}

// lastDeepReorgWarn rate-limits the stale-branch error to once per 5 minutes (unix seconds).
var lastDeepReorgWarn int64

const (
	// peerTipClaimTTL bounds how long an unrefreshed peer height claim may hold the sync gate.
	// SyncBestPeer refreshes claims from live peers every 15s, so honest claims never age out.
	peerTipClaimTTL = 5 * time.Minute
	// maxPeerTipClaims caps the per-host claim table; the oldest claim is evicted when full.
	maxPeerTipClaims = 512
	// peerTipClaimBaseLead is the height lead over the local tip accepted regardless of tip age.
	peerTipClaimBaseLead = 2 * core.MaxReorganizationDepth
)

// peerTipClaim is an unverified height/chainwork announcement from a single peer host.
type peerTipClaim struct {
	height     int
	chainwork  *big.Int
	observedAt time.Time
}

// peerTipClaimKey groups claims per host so one host cannot multiply its weight across ports.
func peerTipClaimKey(peerAddress string) string {
	host, _, err := net.SplitHostPort(peerAddress)
	if err != nil || host == "" || host == "127.0.0.1" || host == "::1" || host == "localhost" {
		return peerAddress
	}
	return host
}

// maxPlausiblePeerLead returns the largest height lead over the local tip that a peer may claim.
// It allows blocks at up to 4x the target rate since the local tip timestamp plus a fixed margin,
// which keeps initial block download from genesis unaffected while rejecting absurd heights.
func maxPlausiblePeerLead(localTipTimestamp int64, now time.Time) int {
	elapsed := now.Unix() - localTipTimestamp
	if elapsed < 0 {
		elapsed = 0
	}
	lead := elapsed*4/core.TargetBlockTimeSeconds + int64(peerTipClaimBaseLead)
	if lead > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(lead)
}

// recordPeerTipClaim stores the latest height/chainwork claim reported by peerAddress.
func (p *PeerServer) recordPeerTipClaim(peerAddress string, height int, cw *big.Int) {
	if height < 0 {
		return
	}
	key := peerTipClaimKey(peerAddress)
	claim := peerTipClaim{height: height, observedAt: time.Now()}
	if cw != nil && cw.Sign() > 0 {
		claim.chainwork = new(big.Int).Set(cw)
	}

	p.syncStateMu.Lock()
	defer p.syncStateMu.Unlock()
	// A host that recently failed to deliver what it claimed must deliver before its claims count.
	if p.syncFailures[key].active(claim.observedAt) {
		delete(p.peerTipClaims, key)
		return
	}
	if p.peerTipClaims == nil {
		p.peerTipClaims = make(map[string]peerTipClaim)
	}
	if _, exists := p.peerTipClaims[key]; !exists && len(p.peerTipClaims) >= maxPeerTipClaims {
		var oldestKey string
		var oldest time.Time
		for k, c := range p.peerTipClaims {
			if oldestKey == "" || c.observedAt.Before(oldest) {
				oldestKey, oldest = k, c.observedAt
			}
		}
		delete(p.peerTipClaims, oldestKey)
	}
	p.peerTipClaims[key] = claim
}

// bestClaimedPeerHeightLocked returns the highest fresh, plausible claim from a peer that reports
// more chainwork than the local chain (or a greater height when it reports no chainwork), pruning
// expired entries. Caller must hold syncStateMu for writing.
func (p *PeerServer) bestClaimedPeerHeightLocked(localHeight int, localCW *big.Int, localTipTimestamp int64, now time.Time) int {
	best := 0
	maxHeight := localHeight + maxPlausiblePeerLead(localTipTimestamp, now)
	for key, c := range p.peerTipClaims {
		if now.Sub(c.observedAt) > peerTipClaimTTL {
			delete(p.peerTipClaims, key)
			continue
		}
		if c.height <= localHeight || c.height > maxHeight {
			continue
		}
		if c.chainwork != nil && localCW != nil && localCW.Sign() > 0 && c.chainwork.Cmp(localCW) <= 0 {
			continue
		}
		if c.height > best {
			best = c.height
		}
	}
	return best
}

// markSyncCaughtUp records a completed sync round. It never raises the observed peer height:
// only fresh claims evaluated in GetSyncStatus can hold the sync gate.
func (p *PeerServer) markSyncCaughtUp() {
	p.syncStateMu.Lock()
	p.initialSyncDone = true
	p.lastSyncSuccess = time.Now()
	p.syncStateMu.Unlock()
}

func computeSyncProgress(localH, bestH int, synced bool) float64 {
	if synced {
		return 100.0
	}
	if bestH <= 0 || localH <= 0 {
		return 0.0
	}
	if localH >= bestH {
		return 99.9
	}
	pct := float64(localH) * 100.0 / float64(bestH)
	if pct > 99.9 {
		pct = 99.9
	}
	if pct < 0 {
		pct = 0
	}
	return pct
}

// GetSyncStatus reports whether the node has completed peer synchronization and is safe to mine.
func (p *PeerServer) GetSyncStatus() SyncStatus {
	if p == nil {
		return SyncStatus{Synced: true, InitialSyncDone: true, SyncProgress: 100.0}
	}

	localHeight := 0
	var localTipTimestamp int64
	var localCW *big.Int
	if p.Blockchain != nil {
		p.Blockchain.Lock.RLock()
		localTip := p.Blockchain.GetLatestBlockUnsafe()
		localHeight = localTip.Index
		localTipTimestamp = localTip.Timestamp
		localCW = p.Blockchain.GetTotalChainworkUnsafe()
		p.Blockchain.Lock.RUnlock()
	}

	peersActive := p.GetPeersActive()
	peersKnown := p.GetPeersKnown()

	p.seedMu.RLock()
	hasSeeds := len(p.seedPeers) > 0
	p.seedMu.RUnlock()

	p.syncMu.Lock()
	activeSyncOps := 0
	for _, holdsGate := range p.syncingHosts {
		if holdsGate {
			activeSyncOps++
		}
	}
	p.syncMu.Unlock()

	p.syncStateMu.Lock()
	cfgSeeds := p.hasConfiguredSeeds
	bestH := p.bestClaimedPeerHeightLocked(localHeight, localCW, localTipTimestamp, time.Now())
	initDone := p.initialSyncDone
	p.syncStateMu.Unlock()

	if cfgSeeds {
		hasSeeds = true
	}

	netID := p.GetNetworkID()
	isPublicNet := netID == core.MainnetProfile.NetworkID || netID == core.TestnetProfile.NetworkID
	requiresPeerSync := isPublicNet && !core.IsLocalMainnet() && (hasSeeds || peersKnown > 0 || peersActive > 0)

	st := SyncStatus{
		InitialSyncDone: initDone,
		LocalHeight:     localHeight,
		BestPeerHeight:  bestH,
		PeersActive:     peersActive,
	}
	if st.BestPeerHeight < localHeight {
		st.BestPeerHeight = localHeight
	}

	if !requiresPeerSync {
		st.Syncing = activeSyncOps > 0
		st.Synced = activeSyncOps == 0
		if st.Synced {
			st.SyncProgress = 100.0
		} else {
			st.SyncProgress = computeSyncProgress(localHeight, st.BestPeerHeight, false)
			st.Reason = fmt.Sprintf("Synchronizing blockchain (#%d / #%d)...", localHeight, st.BestPeerHeight)
		}
		return st
	}

	if peersActive == 0 {
		st.Syncing = true
		st.Synced = false
		st.SyncProgress = computeSyncProgress(localHeight, st.BestPeerHeight, false)
		st.Reason = "Waiting for P2P peers to connect..."
		return st
	}

	if !initDone || activeSyncOps > 0 || (bestH > 0 && localHeight+1 < bestH) {
		st.Syncing = true
		st.Synced = false
		st.SyncProgress = computeSyncProgress(localHeight, st.BestPeerHeight, false)
		if bestH > 0 {
			st.Reason = fmt.Sprintf("Synchronizing blockchain (#%d / #%d)...", localHeight, bestH)
		} else {
			st.Reason = "Completing initial peer sync..."
		}
		return st
	}

	st.Syncing = false
	st.Synced = true
	st.SyncProgress = 100.0
	return st
}

// SyncBestPeer asks all verified peers for their height and syncs with the one that claims the most
// chainwork [N-09, N-16]. Claims are unverified, so when that peer delivers nothing the next best ones
// are tried, up to maxSyncCandidatesPerRound. It is the only place that marks the node as caught up,
// because that needs the answers of all peers rather than of one.
//
// Addresses that were never verified are checked in the background and take part once they answered.
// They are asked directly only if no verified peer answers, as on the first start.
func (p *PeerServer) SyncBestPeer() {
	if p.Blockchain == nil || p.isShuttingDown() {
		return
	}
	verified, untested := p.relayTargets()
	if len(verified)+len(untested) == 0 {
		return
	}

	p.Blockchain.Lock.RLock()
	localLatest := p.Blockchain.GetLatestBlockUnsafe()
	localChainwork := p.Blockchain.GetTotalChainworkUnsafe()
	p.Blockchain.Lock.RUnlock()

	var mu sync.Mutex
	var failedPeers []string
	succeeded := 0
	markFailed := func(addr string) {
		mu.Lock()
		failedPeers = append(failedPeers, addr)
		mu.Unlock()
	}
	type peerAnswer struct {
		addr      string
		height    int
		networkID string
	}
	recordSuccess := func(a peerAnswer) {
		if err := p.RecordPeerSuccess(a.addr, a.height, a.networkID); err != nil {
			core.LogDebug(core.LogCategoryNet, "Failed to persist peer store on success for %s: %v", a.addr, err)
		}
	}
	var notAhead []peerAnswer
	ahead := make(map[string]peerAnswer)
	var candidates []syncCandidate
	pushTargets := make(map[string]int) // peers with less chainwork than us -> their height

	askPeer := func(peerAddr string) {
		if p.isShuttingDown() {
			return
		}
		resp, err := p.QueryPeer(peerAddr, Message{NetworkID: p.GetNetworkID(), Type: "GET_HEIGHT"}, 3*time.Second)
		if err != nil {
			if p.isLocalOutboundError(err) {
				return
			}
			debugLogf("[SYNC] GET_HEIGHT failed peer=%s err=%v", peerAddr, err)
			markFailed(peerAddr)
			return
		}
		if resp == nil || resp.Type != "HEIGHT_RESPONSE" {
			core.LogWarn(core.LogCategorySync, "Unexpected height response peer=%s resp=%+v", peerAddr, resp)
			if rerr := p.RecordPeerFailure(peerAddr); rerr != nil {
				core.LogDebug(core.LogCategoryNet, "Failed to persist peer store on failure for %s: %v", peerAddr, rerr)
			}
			return
		}
		var hr HeightResponse
		b, _ := json.Marshal(resp.Payload)
		if json.Unmarshal(b, &hr) != nil {
			if rerr := p.RecordPeerFailure(peerAddr); rerr != nil {
				core.LogDebug(core.LogCategoryNet, "Failed to persist peer store on failure for %s: %v", peerAddr, rerr)
			}
			return
		}

		peerCW, ok := parsePeerChainwork(hr.Chainwork)
		if !ok {
			peerCW = big.NewInt(0)
		}
		p.recordPeerTipClaim(peerAddr, hr.Height, peerCW)

		mu.Lock()
		defer mu.Unlock()
		succeeded++
		answer := peerAnswer{addr: peerAddr, height: hr.Height, networkID: resp.NetworkID}
		if claimsMoreWork(peerCW, hr.Height, localChainwork, localLatest.Index) {
			ahead[peerAddr] = answer
			candidates = append(candidates, syncCandidate{addr: peerAddr, height: hr.Height, chainwork: peerCW})
		} else {
			notAhead = append(notAhead, answer)
		}
		if peerCW.Sign() > 0 && localChainwork.Cmp(peerCW) > 0 && shouldPushTo(localLatest.Index, hr.Height, true) {
			pushTargets[peerAddr] = hr.Height
		}
	}
	askPeers := func(peers []string) {
		sem := make(chan struct{}, MaxSyncConcurrency)
		var wg sync.WaitGroup
		for _, peer := range peers {
			sem <- struct{}{}
			wg.Add(1)
			go func(peer string) {
				defer func() {
					<-sem
					wg.Done()
				}()
				askPeer(peer)
			}(peer)
		}
		wg.Wait()
	}

	askPeers(verified)
	if succeeded == 0 {
		askPeers(samplePeers(untested, maxUntestedSyncPeers))
	} else {
		p.launchNewPeerProbes(untested)
	}

	// If every peer failed, our own connectivity is the likely culprit: do not punish the peers.
	if succeeded > 0 {
		for _, addr := range failedPeers {
			if rerr := p.RecordPeerFailure(addr); rerr != nil {
				core.LogDebug(core.LogCategoryNet, "Failed to persist peer store on failure for %s: %v", addr, rerr)
			}
		}
	} else if len(failedPeers) > 0 {
		core.LogWarn(core.LogCategorySync, "No peer answered (%d tried): network connectivity lost? Will keep retrying.", len(failedPeers))
	}

	// Promote peers to the tried table and persist them [N-16]. A peer that claims to be ahead only
	// counts as a success once it delivers, otherwise its answer to GET_HEIGHT would reset the
	// failures recorded for not delivering. Candidates that are not tried in this round are
	// recorded right away, since a sync can take hours.
	for _, a := range notAhead {
		recordSuccess(a)
	}
	ranked := p.rankSyncCandidates(candidates)
	if len(ranked) > maxSyncCandidatesPerRound {
		for _, c := range ranked[maxSyncCandidatesPerRound:] {
			if p.syncFailureCount(c.addr) == 0 {
				recordSuccess(ahead[c.addr])
			}
		}
		ranked = ranked[:maxSyncCandidatesPerRound]
	}

	delivered := false
	trusted := len(notAhead) > 0 // some answer is consistent with the local chain
	for _, c := range ranked {
		if p.isShuttingDown() {
			return
		}
		if delivered {
			if p.syncFailureCount(c.addr) == 0 {
				recordSuccess(ahead[c.addr])
			}
			continue
		}
		switch p.syncFromPeer(c.addr) {
		case syncDelivered:
			delivered, trusted = true, true
			recordSuccess(ahead[c.addr])
		case syncNotAhead:
			p.Blockchain.Lock.RLock()
			height, chainwork := p.Blockchain.GetLatestBlockUnsafe().Index, p.Blockchain.GetTotalChainworkUnsafe()
			p.Blockchain.Lock.RUnlock()
			if claimsMoreWork(c.chainwork, c.height, chainwork, height) {
				// The peer took back a claim that the local chain has not met.
				p.noteSyncFailure(c.addr)
				continue
			}
			trusted = true
			recordSuccess(ahead[c.addr])
		}
	}

	p.Blockchain.Lock.RLock()
	tipHeight := p.Blockchain.GetLatestBlockUnsafe().Index
	tipChainwork := p.Blockchain.GetTotalChainworkUnsafe()
	p.Blockchain.Lock.RUnlock()
	if trusted && p.syncClaimsSettled(candidates, tipChainwork, tipHeight) {
		p.markSyncCaughtUp()
	}

	if !delivered {
		// No peer had more to offer. Offer our heavier chain to peers that lack it, since a peer
		// behind NAT cannot be reached by their own catch-up dial.
		// Tracked and bounded by MaxConcurrentChainPushes; peers left out get the offer next round.
		for addr, h := range pushTargets {
			if !p.launchChainPush(addr, h) {
				break
			}
		}
	}
}

// GenerateBlockLocators builds a sparse list of block hashes (exponential backoff)
// starting from the local tip down to genesis [N-14]
func (p *PeerServer) GenerateBlockLocators() []string {
	if p.Blockchain == nil {
		return []string{core.GenesisHash}
	}
	p.Blockchain.Lock.RLock()
	defer p.Blockchain.Lock.RUnlock()

	chain := p.Blockchain.Chain
	if len(chain) == 0 {
		return []string{core.GenesisHash}
	}

	var locators []string
	step := 1
	idx := len(chain) - 1
	for idx > 0 {
		locators = append(locators, chain[idx].Hash)
		if len(locators) >= 10 {
			step *= 2
		}
		idx -= step
	}
	locators = append(locators, chain[0].Hash)
	return locators
}

// RequestChainSync synchronizes blocks from a peer using GET_FORKPOINT, bounded GET_BLOCK_RANGE chunks,
// and atomic ResolveFork reorganization [N-14].
func (p *PeerServer) RequestChainSync(peerAddress string) {
	p.syncFromPeer(peerAddress)
}

// syncFromPeer is RequestChainSync with the result of the attempt. A peer that claims more work but
// delivers nothing is recorded with noteSyncFailure.
func (p *PeerServer) syncFromPeer(peerAddress string) (outcome syncOutcome) {
	if p.Blockchain == nil || p.isShuttingDown() || p.isPeerUnreachable(peerAddress) || p.isPeerBanned(peerAddress) {
		return syncSkipped
	}
	syncKey := peerTipClaimKey(peerAddress)
	// A host that recently failed to deliver cannot close the sync gate by starting another sync.
	holdsGate := p.syncFailureCount(peerAddress) == 0
	p.syncMu.Lock()
	if p.syncingHosts == nil {
		p.syncingHosts = make(map[string]bool)
	}
	if _, running := p.syncingHosts[syncKey]; running {
		p.syncMu.Unlock()
		return syncSkipped
	}
	p.syncingHosts[syncKey] = holdsGate
	p.syncMu.Unlock()

	defer func() {
		p.syncMu.Lock()
		delete(p.syncingHosts, syncKey)
		p.syncMu.Unlock()
	}()

	// 1. Query peer's height and cumulative chainwork in O(1) [N-01, N-14]
	heightResp, err := p.QueryPeer(peerAddress, Message{
		NetworkID: p.GetNetworkID(),
		Type:      "GET_HEIGHT",
		Payload:   nil,
	}, 5*time.Second)

	// QueryPeer has already checked the type and the fields of the height response.
	var hr HeightResponse
	var peerChainwork *big.Int
	if err == nil {
		var payload []byte
		if payload, err = heightResp.PayloadBytes(); err == nil {
			err = json.Unmarshal(payload, &hr)
		}
		var ok bool
		if peerChainwork, ok = parsePeerChainwork(hr.Chainwork); err == nil && !ok {
			err = errors.New("invalid chainwork")
		}
	}
	if err != nil {
		if p.isLocalOutboundError(err) {
			return syncSkipped
		}
		core.LogDebug(core.LogCategorySync, "GET_HEIGHT failed peer=%s err=%v", peerAddress, err)
		_ = p.RecordPeerFailure(peerAddress)
		p.noteSyncFailure(peerAddress)
		return syncFailed
	}

	p.Blockchain.Lock.RLock()
	localLatest := p.Blockchain.GetLatestBlockUnsafe()
	localChainwork := p.Blockchain.GetTotalChainworkUnsafe()
	p.Blockchain.Lock.RUnlock()

	p.recordPeerTipClaim(peerAddress, hr.Height, peerChainwork)

	if !claimsMoreWork(peerChainwork, hr.Height, localChainwork, localLatest.Index) {
		// Offer the missing blocks through the tracked and bounded push instead of sending them from
		// here, where a peer that reports a low height would occupy the sync worker.
		if localChainwork.Cmp(peerChainwork) > 0 && shouldPushTo(localLatest.Index, hr.Height, true) {
			p.launchChainPush(peerAddress, hr.Height)
		}
		return syncNotAhead
	}

	fmt.Printf("[P2P] Starting block sync from peer %s (Local: #%d CW:%s, Peer: #%d CW:%s)...\n",
		peerAddress, localLatest.Index, localChainwork.String(), hr.Height, peerChainwork.String())

	// Judge the peer by what it delivered. A peer that claims to be ahead but does not deliver loses
	// its claim and pauses, so an inflated HEIGHT_RESPONSE cannot keep the sync gate closed or win
	// every sync round.
	delivered := false // the peer itself, not a failover peer, delivered adopted blocks
	complete := false  // the sync reached the height the peer claimed
	tooSlow := false
	outcome = syncFailed
	defer func() {
		if outcome == syncSkipped {
			return
		}
		p.Blockchain.Lock.RLock()
		tipHeight := p.Blockchain.GetLatestBlockUnsafe().Index
		tipChainwork := p.Blockchain.GetTotalChainworkUnsafe()
		p.Blockchain.Lock.RUnlock()
		claimMet := !claimsMoreWork(peerChainwork, hr.Height, tipChainwork, tipHeight)
		switch {
		case delivered:
			outcome = syncDelivered
			if claimMet {
				p.clearSyncFailure(peerAddress)
			} else if complete || tooSlow {
				p.noteSyncFailure(peerAddress)
			}
		case claimMet:
			outcome = syncNotAhead // the blocks arrived from elsewhere meanwhile
		default:
			p.noteSyncFailure(peerAddress)
		}
	}()

	// 2. Discover common ancestor fork point using block locators [N-14]
	forkResp, err := p.QueryPeer(peerAddress, Message{
		NetworkID: p.GetNetworkID(),
		Type:      "GET_FORKPOINT",
		Payload:   ForkpointRequest{Locators: p.GenerateBlockLocators()},
	}, 5*time.Second)
	var fpResp ForkpointResponse
	if err == nil {
		var payload []byte
		if payload, err = forkResp.PayloadBytes(); err == nil {
			err = json.Unmarshal(payload, &fpResp)
		}
	}
	if err != nil {
		if p.isLocalOutboundError(err) {
			return syncSkipped
		}
		core.LogDebug(core.LogCategorySync, "GET_FORKPOINT failed peer=%s err=%v", peerAddress, err)
		_ = p.RecordPeerFailure(peerAddress)
		return syncFailed
	}
	ancestorHeight := fpResp.AncestorHeight
	if !p.isLocalAncestor(ancestorHeight, fpResp.AncestorHash) {
		core.LogWarn(core.LogCategorySync, "Peer %s reported a common ancestor at #%d that is not in the local chain", peerAddress, ancestorHeight)
		return syncFailed
	}

	// Reorg depth check before downloading blocks
	if (localLatest.Index - ancestorHeight) > core.MaxReorganizationDepth {
		if now := time.Now().Unix(); now-atomic.LoadInt64(&lastDeepReorgWarn) >= 300 {
			atomic.StoreInt64(&lastDeepReorgWarn, now)
			core.LogError(core.LogCategorySync,
				"Peer %s has more chainwork but forks %d blocks deep (limit %d): this node is on a stale branch and will NOT reorganize automatically. Stop the node and restart with -resync to rebuild from the network.",
				peerAddress, localLatest.Index-ancestorHeight, core.MaxReorganizationDepth)
		}
		fmt.Printf("[P2P] [!] Rejected deep reorganization from peer %s (depth %d > limit %d)\n",
			peerAddress, localLatest.Index-ancestorHeight, core.MaxReorganizationDepth)
		return syncFailed
	}

	// 3. Fetch missing blocks in continuous bounded batches from ancestorHeight + 1 up to hr.Height.
	// Every batch comes from a single peer, so a rejected batch is always charged to its sender.
	const MaxSyncBlocksPerRequest = 4 * SyncChunkSize // 1000 blocks or MaxSyncBatchBytes per DB commit batch
	currentAncestor := ancestorHeight
	syncPeer := peerAddress
	triedHosts := map[string]bool{syncKey: true}

	for currentAncestor < hr.Height {
		var batchBlocks []core.Block
		batchBytes := 0

		// A batch that forks below the local tip must outweigh the local blocks above the fork
		// point before ResolveFork adopts it (bounded by the reorg depth check above).
		batchWork := new(big.Int)
		var localSuffixWork *big.Int
		p.Blockchain.Lock.RLock()
		if currentAncestor >= len(p.Blockchain.Chain) {
			p.Blockchain.Lock.RUnlock()
			return outcome // the local chain was reorganized below the ancestor meanwhile
		}
		prevHash := p.Blockchain.Chain[currentAncestor].Hash
		tipBefore := p.Blockchain.GetLatestBlockUnsafe().Hash
		isForkBatch := currentAncestor < len(p.Blockchain.Chain)-1
		if isForkBatch {
			localSuffixWork = core.CalculateChainwork(p.Blockchain.Chain[currentAncestor+1:])
		}
		p.Blockchain.Lock.RUnlock()

		var segmentErr error
		batchDeadline := time.Now().Add(syncBatchTimeout)
		for from := currentAncestor + 1; from <= hr.Height; {
			// Safeguard: bound batch by block count and canonical byte budget (MaxSyncBatchBytes = 8 MiB,
			// MaxForkSyncBatchBytes for a fork batch that is not yet heavier than the local chain).
			if syncBatchFull(len(batchBlocks), MaxSyncBlocksPerRequest, batchBytes, isForkBatch, batchWork, localSuffixWork) {
				break
			}
			if p.isShuttingDown() {
				return syncSkipped
			}
			if time.Now().After(batchDeadline) {
				tooSlow = true
				break
			}

			to := min(from+SyncChunkSize-1, hr.Height)
			blocks, err := p.fetchSyncSegment(syncPeer, from, to, prevHash, syncPeer == peerAddress)
			if err != nil {
				core.LogWarn(core.LogCategorySync, "Cannot use blocks #%d-#%d from peer %s: %v", from, to, syncPeer, err)
				segmentErr = err
				break
			}

			batchBlocks = append(batchBlocks, blocks...)
			for i := range blocks {
				batchBytes += blocks[i].Size()
			}
			batchWork.Add(batchWork, core.CalculateChainwork(blocks))
			prevHash = blocks[len(blocks)-1].Hash
			from += len(blocks)
			time.Sleep(10 * time.Millisecond) // Fast pipeline pacing
		}

		// Stop before the batch is applied once shutdown starts, so a long catch-up never applies a
		// batch while the chain is being saved and closed.
		if p.isShuttingDown() {
			return syncSkipped
		}

		// An interrupted fork batch that does not outweigh the local blocks yet is discarded, and
		// the next peer starts again at the fork point.
		usable := len(batchBlocks) > 0
		if isForkBatch && (segmentErr != nil || tooSlow) && batchWork.Cmp(localSuffixWork) <= 0 {
			usable = false
		}
		if usable {
			// 4. Resolve fork or catch-up atomically using ResolveFork for this batch [N-14, HIGH-09]
			if err := p.Blockchain.ResolveFork(currentAncestor, batchBlocks); err != nil {
				fmt.Printf("[P2P] ResolveFork with peer %s failed: %v\n", syncPeer, err)
				insufficientWork := strings.Contains(err.Error(), "chainwork")
				switch {
				case core.IsLocalStorageError(err):
					core.LogError(core.LogCategorySync, "Local storage failure syncing from peer %s (no peer penalty): %v", syncPeer, err)
				case p.tipMovedFrom(tipBefore):
					// The local chain changed while the batch was in flight; nobody is at fault.
				case insufficientWork && syncPeer != peerAddress:
					// A failover peer never claimed to have more work than the local chain.
				default:
					_ = p.RecordPeerFailure(syncPeer)
					if !insufficientWork {
						p.handleBlockValidationError(extractHost(p.getDialableAddress(syncPeer)), "", err)
					}
				}
				return outcome
			}
			if syncPeer == peerAddress {
				delivered = true
			}

			for _, blk := range batchBlocks {
				p.markBlockSeen(blk.Hash)
			}

			p.Blockchain.Lock.RLock()
			newChainLen := len(p.Blockchain.Chain)
			latest := p.Blockchain.GetLatestBlockUnsafe()
			p.Blockchain.Lock.RUnlock()

			currentAncestor = latest.Index

			hashPrefix := latest.Hash
			if len(hashPrefix) > 16 {
				hashPrefix = hashPrefix[:16] + "..."
			}
			core.LogInfo(core.LogCategorySync, "Successfully synchronized %d blocks from peer %s! New height: #%d (%d blocks, tip: %s)",
				len(batchBlocks), syncPeer, newChainLen-1, newChainLen, hashPrefix)

			// Mark and relay new tip
			p.isBlockSeenOrMark(latest.Hash)
			p.processOrphans(latest.Hash)
			p.processOrphanTxs()
		}

		if tooSlow {
			return outcome
		}
		if segmentErr != nil || !usable {
			next := p.nextFailoverPeer(triedHosts, currentAncestor+1)
			if next == "" {
				return outcome
			}
			core.LogInfo(core.LogCategorySync, "Continuing the sync with alternative peer %s at block #%d", next, currentAncestor+1)
			syncPeer = next
		}
	}
	complete = true
	return outcome
}
