package core

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
)

// Canonical Port Constants Table [TASK P1]
// Standard allocation table for Armaxcoin network services (Range: 19332-19343).
// RPC default bind is 127.0.0.1. Shared services (19340-19343) will also bind strictly to 127.0.0.1 by default when implemented.
const (
	// Mainnet Ports
	MainnetRPCPort     = "19332"
	MainnetP2PPort     = "19334"
	MainnetZMQPort     = "19336" // (reserved constant; service not yet instantiated)
	MainnetStratumPort = "19338" // (reserved constant; service not yet instantiated)

	// Testnet Ports
	TestnetRPCPort     = "19333"
	TestnetP2PPort     = "19335"
	TestnetZMQPort     = "19337" // (reserved constant; service not yet instantiated)
	TestnetStratumPort = "19339" // (reserved constant; service not yet instantiated)

	// Shared Services (Common across profiles; default bind to 127.0.0.1)
	APIExplorerPort = "19340"
	WebExplorerPort = "19341"
	WalletAPIPort   = "19342"
	MetricsPort     = "19343"
)

// NetworkProfile encapsulates network-specific parameters and ports [C-33, TASK P1, L3-4]
type NetworkProfile struct {
	Name                        string   `json:"name"`
	NetworkID                   string   `json:"network_id"`
	P2PPort                     string   `json:"p2p_port"`
	RPCPort                     string   `json:"rpc_port"`
	ZMQPort                     string   `json:"zmq_port"`
	StratumPort                 string   `json:"stratum_port"`
	P2PMagic                    string   `json:"p2p_magic"`
	PowLimitHex                 string   `json:"pow_limit_hex"`           // Minimum difficulty ceiling / maximum allowed target [L3-4]
	ArmaxHashPowLimitHex        string   `json:"armaxhash_pow_limit_hex"` // Initial bootstrap target ceiling when ArmaxHash activates
	DefaultSeeds                []string `json:"default_seeds"`
	CoinbaseMaturity            int      `json:"coinbase_maturity"`
	IsMainnet                   bool     `json:"is_mainnet"`                     // [F3] Stable immutable network identity: strictly true only for Mainnet
	ArmaxHashActivationHeight   int64    `json:"armaxhash_activation_height"`    // Block height where PoW switches to ArmaxHash v1 (-1 = disabled / SHA-256d)
	ArmaxHashV2ActivationHeight int64    `json:"armaxhash_v2_activation_height"` // Block height where PoW switches to ArmaxHash v2 Stream-Fast (-1 = disabled)
	// TimestampRulesActivationHeight is the first block height validated with the C1/C2 timestamp
	// rules (MTP-55 and non-decreasing timestamps). A negative value disables the rules.
	TimestampRulesActivationHeight int64 `json:"timestamp_rules_activation_height"`
	// FutureTimestampLimitActivationHeight is the first block height whose timestamp may be at most
	// FutureTimestampLimitSeconds ahead of the validator's clock (instead of 2 hours). Negative disables it.
	FutureTimestampLimitActivationHeight int64 `json:"future_timestamp_limit_activation_height"`
	// AntiStallActivationHeight is the first block height where Option A Anti-Stall Emergency
	// Difficulty Adjustment (TEDR) activates on testnet. Negative disables it.
	AntiStallActivationHeight int64 `json:"anti_stall_activation_height"`
	// ASERTActivationHeight is the first block height where Armax-ASERT-AW activates.
	// Negative disables it.
	ASERTActivationHeight int64 `json:"asert_activation_height"`
	// BlockBinarySizeActivationHeight is the first block height where MaxBlockSize and MaxTxSize
	// are evaluated using compact TxBinaryV1 binary size (BinarySize) instead of legacy JSON Size.
	// Negative disables it.
	BlockBinarySizeActivationHeight int64 `json:"block_binary_size_activation_height"`
	// MempoolBinaryFeeActivationHeight is the first block height where mempool and wallet relay fees
	// switch from legacy JSON Size() to compact TxBinaryV1 BinarySize(). Negative disables it.
	MempoolBinaryFeeActivationHeight int64          `json:"mempool_binary_fee_activation_height"`
	Checkpoints                      map[int]string `json:"checkpoints,omitempty"`
	// AddressHRP is the Bech32 human-readable prefix accepted for addresses on this network.
	// A distinct prefix per network lets wallets and nodes reject cross-network addresses
	// before signing. Testnet keeps "armx" because existing Testnet addresses are bound into
	// its transaction hashes and Genesis.
	AddressHRP string `json:"address_hrp,omitempty"`
	// MultisigActivationHeight is the first block height that accepts ML-DSA-65 M-of-N multisig
	// spends (SigAlg 0x02). Zero or negative disables them, so a profile that omits the field
	// fails closed. Genesis #0 carries no user transactions, so 1 means "from launch".
	MultisigActivationHeight int64 `json:"multisig_activation_height,omitempty"`
	// TreasurySplitEndHeight is the last block height of the 80/20 dual-coinbase subsidy split
	// (blocks #1..end). Zero or negative disables it.
	TreasurySplitEndHeight int64 `json:"treasury_split_end_height,omitempty"`
	// TreasuryAddress receives the tx[1] treasury coinbase while the split is active. The split
	// stays inactive while it is empty, so no block can pay an unpublished address.
	TreasuryAddress string `json:"treasury_address,omitempty"`
}

var (
	// MainnetProfile defines production network settings (requiring >= 3 independent seed operators) [N-20, TASK P1]
	MainnetProfile = NetworkProfile{
		Name:                        "mainnet",
		NetworkID:                   "ARMX-MAINNET-1",
		IsMainnet:                   true, // [F3]
		P2PPort:                     MainnetP2PPort,
		RPCPort:                     MainnetRPCPort,
		ZMQPort:                     MainnetZMQPort,
		StratumPort:                 MainnetStratumPort,
		P2PMagic:                    "ARMX_MAIN",
		PowLimitHex:                 GenesisTargetHex,
		ArmaxHashPowLimitHex:        "00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // Difficulty 5 bootstrap
		CoinbaseMaturity:            100,
		ArmaxHashActivationHeight:   -1, // Skip legacy Argon2id v1 on Mainnet; Genesis #0 stays immutable SHA-256d
		ArmaxHashV2ActivationHeight: 1,  // ArmaxHash v2 Stream-Fast active from Block #1
		// Mainnet remains strictly locked (MainnetLaunched = false); provisional pre-launch staging profile subject to change prior to launch freeze.
		TimestampRulesActivationHeight:       0,
		FutureTimestampLimitActivationHeight: 0,  // C6 10-minute (+600s) future-timestamp limit from Block #1
		AntiStallActivationHeight:            -1, // Strictly disabled on Mainnet
		ASERTActivationHeight:                0,  // Armax-ASERT-AW active from Block #1 (anchored to Genesis #0)
		BlockBinarySizeActivationHeight:      0,  // TxBinaryV1 active from Genesis #0 on Mainnet (MainnetLaunched remains false)
		MempoolBinaryFeeActivationHeight:     0,  // Compact TxBinaryV1 relay fee active from Genesis #0 on Mainnet
		Checkpoints: map[int]string{
			0: GenesisHash,
		},
		AddressHRP:               MainnetAddressHRP,
		MultisigActivationHeight: 1, // Treasury custody multisig from the first spendable block
		TreasurySplitEndHeight:   108000,
		// TreasuryAddress is intentionally empty until the Mainnet M-of-N treasury multisig address
		// is published; TestTreasurySplit_ProfilesAndLaunchGate blocks launch without it.
		TreasuryAddress: "",
		DefaultSeeds: []string{
			"id.armax-coin.cloud:" + MainnetP2PPort,
			"armax-coin.cloud:" + MainnetP2PPort,
			"202.10.34.180:" + MainnetP2PPort,
		},
	}

	// TestnetProfile defines public test network settings (requiring >= 3 independent seed operators) [N-20, TASK P1]
	TestnetProfile = NetworkProfile{
		Name:                        "testnet",
		NetworkID:                   "ARMX-TESTNET-1",
		P2PPort:                     TestnetP2PPort,
		RPCPort:                     TestnetRPCPort,
		ZMQPort:                     TestnetZMQPort,
		StratumPort:                 TestnetStratumPort,
		P2PMagic:                    "ARMX_TEST",
		PowLimitHex:                 TestnetGenesisTargetHex,
		ArmaxHashPowLimitHex:        "000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // Difficulty 3 bootstrap (4,096 hashes)
		CoinbaseMaturity:            10,
		ArmaxHashActivationHeight:   520,  // Activated at block #520 on testnet
		ArmaxHashV2ActivationHeight: 2500, // Hard fork activation at block #2500 on testnet
		// Hard fork: C1/C2 timestamp rules (MTP-55, non-decreasing timestamps) from block #8000 on testnet.
		TimestampRulesActivationHeight: 8000,
		// Hard fork: 10-minute future-timestamp limit from block #20000 on testnet.
		FutureTimestampLimitActivationHeight: 20000,
		// Hard fork: Anti-stall emergency difficulty adjustment (TEDR) from block #13293 on testnet.
		AntiStallActivationHeight: 13293,
		// Hard fork: Armax-ASERT-AW DAA engine from block #13335 on testnet.
		ASERTActivationHeight: 13335,
		// Hard fork: TxBinaryV1 block/tx size evaluation from block #20000 on testnet.
		BlockBinarySizeActivationHeight:  20000,
		MempoolBinaryFeeActivationHeight: -1, // Keep JSON-size relay fee (11,000 Armoids) on mixed v1.0.12/v1.0.13 Testnet
		Checkpoints: map[int]string{
			0: TestnetGenesisHash,
		},
		AddressHRP:               TestnetAddressHRP,
		MultisigActivationHeight: -1, // Not deployed on Testnet: v1.0.12 nodes cannot parse SigAlg 0x02
		DefaultSeeds: []string{
			"testnet-seed1.armax-coin.cloud:" + TestnetP2PPort,
			"testnet-seed2.armax-coin.cloud:" + TestnetP2PPort,
			"testnet-seed3.armax-coin.cloud:" + TestnetP2PPort,
		},
	}

	// SoakProfile defines local test profile with 16-bit target (Difficulty 4) for soak/chaos testing [L3-5]
	SoakProfile = NetworkProfile{
		Name:                        "soak",
		NetworkID:                   "ARMX-SOAK-1",
		P2PPort:                     "29335",
		RPCPort:                     "29333",
		P2PMagic:                    "ARMX_SOAK",
		PowLimitHex:                 "0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		ArmaxHashPowLimitHex:        "0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // Difficulty 4 bootstrap
		CoinbaseMaturity:            100,
		ArmaxHashActivationHeight:   -1,
		ArmaxHashV2ActivationHeight: -1,
		DefaultSeeds:                []string{},
		AddressHRP:                  SoakAddressHRP,
		MultisigActivationHeight:    -1,

		TimestampRulesActivationHeight:       -1,
		FutureTimestampLimitActivationHeight: -1,
		AntiStallActivationHeight:            -1,
		ASERTActivationHeight:                -1,
		BlockBinarySizeActivationHeight:      -1,
		MempoolBinaryFeeActivationHeight:     -1,
	}

	// RegtestProfile defines private local regression testing profile [L4-8]
	RegtestProfile = NetworkProfile{
		Name:                        "regtest",
		NetworkID:                   "ARMX-REGTEST-1",
		P2PPort:                     "29334",
		RPCPort:                     "29332",
		ZMQPort:                     "29333",
		StratumPort:                 "29335",
		P2PMagic:                    "ARMX_REGT",
		PowLimitHex:                 "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // 8-bit low target [L4-8]
		ArmaxHashPowLimitHex:        "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // Difficulty 2 bootstrap
		CoinbaseMaturity:            1,
		ArmaxHashActivationHeight:   -1,
		ArmaxHashV2ActivationHeight: -1,
		DefaultSeeds:                []string{},
		AddressHRP:                  RegtestAddressHRP,
		MultisigActivationHeight:    1,
		TreasuryAddress:             RegtestTreasuryAddress,
		TreasurySplitEndHeight:      -1, // Enabled per run: ARMX_TREASURY_SPLIT_END_HEIGHT or SetTreasurySplitEndHeight

		TimestampRulesActivationHeight:       -1,
		FutureTimestampLimitActivationHeight: -1,
		AntiStallActivationHeight:            -1,
		ASERTActivationHeight:                -1,
		BlockBinarySizeActivationHeight:      -1,
		MempoolBinaryFeeActivationHeight:     -1,
	}
)

// MainnetLaunched indicates whether production mainnet has officially launched [L4-1].
// While false, mainnet is locked and all tools default to testnet.
const MainnetLaunched = false

var (
	netMu                                    sync.RWMutex
	activeNetwork                            = TestnetProfile // [L4-1] Testnet is default network profile; read it with GetActiveNetwork, change it with SetNetwork
	networkInitialized                       bool
	allowNetworkResetHook                    func() bool
	allowMainnetInTestsHook                  func() bool
	networkIDOverrideHook                    func() string
	armaxHashActivationHeightOverride        *int64 // nil means use network profile or env
	armaxHashV2ActivationHeightOverride      *int64 // nil means use network profile or env
	timestampRulesHeightOverride             *int64 // nil means use network profile
	futureLimitHeightOverride                *int64 // nil means use network profile
	antiStallActivationHeightOverride        *int64 // nil means use network profile
	asertActivationHeightOverride            *int64 // nil means use network profile
	blockBinarySizeActivationHeightOverride  *int64 // nil means use network profile
	mempoolBinaryFeeActivationHeightOverride *int64 // nil means use network profile
	testGlobalNetworkLock                    sync.Mutex

	localMainnetMu      sync.RWMutex
	localMainnetEnabled bool
)

// EnableLocalMainnet explicitly activates local mainnet mode for the process [L4-1].
// In this mode, the mainnet profile is permitted to run, but strictly constrained
// to local loopback operations without public seeds or external P2P connections.
func EnableLocalMainnet() {
	localMainnetMu.Lock()
	defer localMainnetMu.Unlock()
	localMainnetEnabled = true
}

// DisableLocalMainnet disables local mainnet mode.
func DisableLocalMainnet() {
	localMainnetMu.Lock()
	defer localMainnetMu.Unlock()
	localMainnetEnabled = false
}

// IsLocalMainnet reports whether local mainnet mode is currently active.
func IsLocalMainnet() bool {
	localMainnetMu.RLock()
	defer localMainnetMu.RUnlock()
	return localMainnetEnabled
}

// NetworkID returns the active network profile's NetworkID dynamically [L1-2].
// It safely snapshots the hook and default network ID while holding netMu.RLock,
// and invokes the hook outside the lock to prevent re-entrant deadlocks.
// NOTE: Snapshotting the hook pointer ensures that accessing the hook variable is
// thread-safe and allows the hook itself to re-entrantly invoke functions that acquire
// netMu.Lock() without deadlock. However, any internal state, shared objects, or closures
// accessed by the hook function must be managed thread-safely by the caller.
func NetworkID() string {
	netMu.RLock()
	hook := networkIDOverrideHook
	defaultNetID := activeNetwork.NetworkID
	netMu.RUnlock()

	if hook != nil {
		return hook()
	}
	return defaultNetID
}

// AcquireNetworkTestLock acquires the global test mutex to serialize tests that mutate
// network profiles, activation heights, or network hooks.
// It returns an unlock function suitable for defer or t.Cleanup.
func AcquireNetworkTestLock() func() {
	testGlobalNetworkLock.Lock()
	return func() {
		testGlobalNetworkLock.Unlock()
	}
}

// SetNetworkIDOverrideForTesting installs a temporary hook to override NetworkID in tests.
// It returns a cleanup function that restores the previous hook state.
func SetNetworkIDOverrideForTesting(fn func() string) func() {
	netMu.Lock()
	prev := networkIDOverrideHook
	networkIDOverrideHook = fn
	netMu.Unlock()
	return func() {
		netMu.Lock()
		networkIDOverrideHook = prev
		netMu.Unlock()
	}
}

// GetArmaxHashActivationHeight returns the block height where ArmaxHash PoW activates.
// An activation height < 0 indicates ArmaxHash is disabled (using legacy SHA-256d).
// A runtime override never applies on Mainnet: its PoW schedule is fixed by the profile.
func GetArmaxHashActivationHeight() int64 {
	netMu.RLock()
	defer netMu.RUnlock()
	if armaxHashActivationHeightOverride != nil && !activeNetwork.IsMainnet {
		return *armaxHashActivationHeightOverride
	}
	// Rehearsal hook: strictly regtest only to protect production consensus [HIGH-02]
	if activeNetwork.Name == "regtest" {
		if val := os.Getenv("ARMX_ARMAXHASH_HEIGHT"); val != "" {
			if h, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil && h >= -1 && h <= math.MaxInt32 {
				return h
			}
		}
	}
	return activeNetwork.ArmaxHashActivationHeight
}

// SetArmaxHashActivationHeight dynamically sets or overrides the ArmaxHash activation height.
// Passing -1 disables ArmaxHash (reverting to SHA-256d only).
func SetArmaxHashActivationHeight(height int64) {
	netMu.Lock()
	defer netMu.Unlock()
	armaxHashActivationHeightOverride = &height
}

// ResetArmaxHashActivationHeightOverride clears any dynamic override, reverting to network profile defaults.
func ResetArmaxHashActivationHeightOverride() {
	netMu.Lock()
	defer netMu.Unlock()
	armaxHashActivationHeightOverride = nil
}

// IsArmaxHashActive returns true if the block at the specified index must be evaluated with ArmaxHash.
// ArmaxHash is strictly disabled when activation height <= 0 (e.g. default -1).
// Genesis block (index 0) is permanently locked to SHA-256d.
func IsArmaxHashActive(blockIndex int) bool {
	act := GetArmaxHashActivationHeight()
	if act <= 0 {
		return false
	}
	if blockIndex < 0 {
		return false
	}
	return int64(blockIndex) >= act
}

// GetArmaxHashV2ActivationHeight returns the block height where ArmaxHash v2 (Stream-Fast) activates.
// An activation height <= 0 indicates ArmaxHash v2 is disabled.
// A runtime override never applies on Mainnet: its PoW schedule is fixed by the profile.
func GetArmaxHashV2ActivationHeight() int64 {
	netMu.RLock()
	defer netMu.RUnlock()
	if armaxHashV2ActivationHeightOverride != nil && !activeNetwork.IsMainnet {
		return *armaxHashV2ActivationHeightOverride
	}
	// Rehearsal hook: strictly regtest only to protect production consensus [HIGH-02]
	if activeNetwork.Name == "regtest" {
		if val := os.Getenv("ARMX_ARMAXHASH_V2_HEIGHT"); val != "" {
			if h, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil && h >= -1 && h <= math.MaxInt32 {
				return h
			}
		}
	}
	return activeNetwork.ArmaxHashV2ActivationHeight
}

// SetArmaxHashV2ActivationHeight dynamically sets or overrides the ArmaxHash v2 activation height.
// Passing -1 disables ArmaxHash v2.
func SetArmaxHashV2ActivationHeight(height int64) {
	netMu.Lock()
	defer netMu.Unlock()
	armaxHashV2ActivationHeightOverride = &height
}

// ResetArmaxHashV2ActivationHeightOverride clears any dynamic override, reverting to network profile defaults.
func ResetArmaxHashV2ActivationHeightOverride() {
	netMu.Lock()
	defer netMu.Unlock()
	armaxHashV2ActivationHeightOverride = nil
}

// IsArmaxHashV2Active returns true if the block at the specified index must be evaluated with ArmaxHash v2.
// ArmaxHash v2 is strictly disabled when activation height <= 0 (e.g. default -1).
func IsArmaxHashV2Active(blockIndex int) bool {
	act := GetArmaxHashV2ActivationHeight()
	if act <= 0 {
		return false
	}
	if blockIndex < 0 {
		return false
	}
	return int64(blockIndex) >= act
}

// IsAnyArmaxHashActive reports whether either ArmaxHash v1 or ArmaxHash v2 is active at blockIndex.
func IsAnyArmaxHashActive(blockIndex int) bool {
	return IsArmaxHashActive(blockIndex) || IsArmaxHashV2Active(blockIndex)
}

// GetEffectiveArmaxHashActivationHeight returns the earliest positive activation height
// among ArmaxHash v1 and ArmaxHash v2, or -1 if neither PoW upgrade is active.
func GetEffectiveArmaxHashActivationHeight() int64 {
	v1 := GetArmaxHashActivationHeight()
	v2 := GetArmaxHashV2ActivationHeight()
	switch {
	case v1 > 0 && v2 > 0:
		if v1 <= v2 {
			return v1
		}
		return v2
	case v1 > 0:
		return v1
	case v2 > 0:
		return v2
	default:
		return -1
	}
}

// ProfileForNetworkID returns the immutable canonical NetworkProfile definition for netID.
func ProfileForNetworkID(netID string) (NetworkProfile, bool) {
	switch strings.ToUpper(strings.TrimSpace(netID)) {
	case "ARMX-MAINNET-1", "MAINNET":
		return MainnetProfile, true
	case "ARMX-TESTNET-1", "TESTNET":
		return TestnetProfile, true
	case "ARMX-SOAK-1", "SOAK":
		return SoakProfile, true
	case "ARMX-REGTEST-1", "REGTEST":
		return RegtestProfile, true
	default:
		return NetworkProfile{}, false
	}
}

// GetAntiStallActivationHeight returns the block height where Option A Anti-Stall Emergency
// Difficulty Adjustment (TEDR) activates. A value <= 0 or -1 indicates it is disabled.
// A runtime override never applies on Mainnet.
func GetAntiStallActivationHeight() int64 {
	netMu.RLock()
	defer netMu.RUnlock()
	if antiStallActivationHeightOverride != nil && !activeNetwork.IsMainnet {
		return *antiStallActivationHeightOverride
	}
	// Rehearsal hook: strictly regtest only to protect production consensus
	if activeNetwork.Name == "regtest" {
		if val := os.Getenv("ARMX_ANTI_STALL_HEIGHT"); val != "" {
			if h, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil && h >= -1 && h <= math.MaxInt32 {
				return h
			}
		}
	}
	return activeNetwork.AntiStallActivationHeight
}

// SetAntiStallActivationHeight dynamically overrides the anti-stall activation height (intended for tests).
func SetAntiStallActivationHeight(height int64) {
	netMu.Lock()
	defer netMu.Unlock()
	antiStallActivationHeightOverride = &height
}

// ResetAntiStallActivationHeightOverride restores the network profile default.
func ResetAntiStallActivationHeightOverride() {
	netMu.Lock()
	defer netMu.Unlock()
	antiStallActivationHeightOverride = nil
}

// IsAntiStallActive returns true if the block at the specified index is evaluated under
// the anti-stall emergency rules. Mainnet is strictly guarded and permanently returns false.
func IsAntiStallActive(blockIndex int) bool {
	netMu.RLock()
	isMain := activeNetwork.IsMainnet
	netMu.RUnlock()
	if isMain {
		return false
	}
	act := GetAntiStallActivationHeight()
	if act <= 0 {
		return false
	}
	if blockIndex < 0 {
		return false
	}
	return int64(blockIndex) >= act
}

// GetASERTActivationHeight returns the block height where Armax-ASERT-AW DAA engine activates.
// A value <= 0 or -1 indicates it is disabled.
// A runtime override never applies on Mainnet.
func GetASERTActivationHeight() int64 {
	netMu.RLock()
	defer netMu.RUnlock()
	if asertActivationHeightOverride != nil && !activeNetwork.IsMainnet {
		return *asertActivationHeightOverride
	}
	// Rehearsal hook: strictly regtest only to protect production consensus
	if activeNetwork.Name == "regtest" {
		if val := os.Getenv("ARMX_ASERT_HEIGHT"); val != "" {
			if h, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil && h >= -1 && h <= math.MaxInt32 {
				return h
			}
		}
	}
	return activeNetwork.ASERTActivationHeight
}

// SetASERTActivationHeight dynamically overrides the ASERT activation height (intended for tests).
func SetASERTActivationHeight(height int64) {
	netMu.Lock()
	defer netMu.Unlock()
	asertActivationHeightOverride = &height
}

// ResetASERTActivationHeightOverride restores the network profile default.
func ResetASERTActivationHeightOverride() {
	netMu.Lock()
	defer netMu.Unlock()
	asertActivationHeightOverride = nil
}

// IsASERTActive returns true if the block at blockIndex is evaluated under the Armax-ASERT-AW DAA rules.
// Mainnet always follows MainnetProfile.ASERTActivationHeight and ignores runtime overrides.
func IsASERTActive(blockIndex int) bool {
	act := GetASERTActivationHeight()
	if act < 0 || blockIndex <= 0 {
		return false
	}
	return int64(blockIndex) >= act
}

// GetBlockBinarySizeActivationHeight returns the block height where binary block/tx size rules activate.
// A negative value indicates binary sizing is disabled.
// A runtime override never applies on Mainnet.
func GetBlockBinarySizeActivationHeight() int64 {
	netMu.RLock()
	defer netMu.RUnlock()
	if blockBinarySizeActivationHeightOverride != nil && !activeNetwork.IsMainnet {
		return *blockBinarySizeActivationHeightOverride
	}
	if activeNetwork.Name == "regtest" {
		if val := os.Getenv("ARMX_BINARY_SIZE_HEIGHT"); val != "" {
			if h, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil && h >= -1 && h <= math.MaxInt32 {
				return h
			}
		}
	}
	return activeNetwork.BlockBinarySizeActivationHeight
}

// SetBlockBinarySizeActivationHeight dynamically overrides the binary block size activation height (for tests).
func SetBlockBinarySizeActivationHeight(height int64) {
	netMu.Lock()
	defer netMu.Unlock()
	blockBinarySizeActivationHeightOverride = &height
}

// ResetBlockBinarySizeActivationHeightOverride restores the network profile default.
func ResetBlockBinarySizeActivationHeightOverride() {
	netMu.Lock()
	defer netMu.Unlock()
	blockBinarySizeActivationHeightOverride = nil
}

// IsBlockBinarySizeActive returns true if the block at blockIndex is evaluated using BinarySize() (TxBinaryV1)
// rather than legacy JSON Size().
func IsBlockBinarySizeActive(blockIndex int) bool {
	act := GetBlockBinarySizeActivationHeight()
	if act < 0 || blockIndex < 0 {
		return false
	}
	return int64(blockIndex) >= act
}

// GetMempoolBinaryFeeActivationHeight returns the block height where mempool and wallet relay fees
// switch to compact TxBinaryV1 BinarySize(). A negative value preserves legacy JSON Size() fees.
// A runtime override never applies on Mainnet.
func GetMempoolBinaryFeeActivationHeight() int64 {
	netMu.RLock()
	defer netMu.RUnlock()
	if mempoolBinaryFeeActivationHeightOverride != nil && !activeNetwork.IsMainnet {
		return *mempoolBinaryFeeActivationHeightOverride
	}
	if activeNetwork.Name == "regtest" {
		if val := os.Getenv("ARMX_MEMPOOL_BINARY_FEE_HEIGHT"); val != "" {
			if h, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil && h >= -1 && h <= math.MaxInt32 {
				return h
			}
		}
	}
	return activeNetwork.MempoolBinaryFeeActivationHeight
}

// SetMempoolBinaryFeeActivationHeight dynamically overrides the binary mempool fee activation height (for tests).
func SetMempoolBinaryFeeActivationHeight(height int64) {
	netMu.Lock()
	defer netMu.Unlock()
	mempoolBinaryFeeActivationHeightOverride = &height
}

// ResetMempoolBinaryFeeActivationHeightOverride restores the network profile default.
func ResetMempoolBinaryFeeActivationHeightOverride() {
	netMu.Lock()
	defer netMu.Unlock()
	mempoolBinaryFeeActivationHeightOverride = nil
}

// IsMempoolBinaryFeeActive returns true if mempool/wallet fee calculation at blockIndex uses BinarySize() (TxBinaryV1).
func IsMempoolBinaryFeeActive(blockIndex int) bool {
	act := GetMempoolBinaryFeeActivationHeight()
	if act < 0 || blockIndex < 0 {
		return false
	}
	return int64(blockIndex) >= act
}

// SetNetwork switches the active network profile thread-safely (e.g. "mainnet", "testnet", "soak") [C-33, L1-2, L3-5, L4-1]
// It must only be called ONCE at application startup; subsequent calls outside testing return an error.
func SetNetwork(name string) error {
	netMu.Lock()
	defer netMu.Unlock()

	allowReset := false
	if allowNetworkResetHook != nil {
		allowReset = allowNetworkResetHook()
	}

	if networkInitialized && !allowReset {
		return fmt.Errorf("network profile already initialized (cannot be changed after start)")
	}

	switch strings.ToLower(strings.TrimSpace(name)) {
	case "testnet", "armx-testnet-1", "":
		activeNetwork = TestnetProfile
	case "mainnet", "armx-mainnet-1":
		if !MainnetLaunched {
			allowTest := false
			if allowMainnetInTestsHook != nil {
				allowTest = allowMainnetInTestsHook()
			}
			if !allowTest && !IsLocalMainnet() {
				//lint:ignore ST1005 Exact user-specified error message required [L4-1]
				return fmt.Errorf("Mainnet has not been launched; please use -network testnet")
			}
		}
		prof := MainnetProfile
		if IsLocalMainnet() {
			prof.DefaultSeeds = []string{}
		}
		activeNetwork = prof
	case "soak", "armx-soak-1", "test":
		activeNetwork = SoakProfile
	case "regtest", "armx-regtest-1":
		activeNetwork = RegtestProfile
	default:
		return fmt.Errorf("unknown network profile: %s (supported: testnet, mainnet, regtest, soak)", name)
	}
	networkInitialized = true
	return nil
}

// GetActiveNetwork returns a copy of the currently active network profile [C-33]
func GetActiveNetwork() NetworkProfile {
	netMu.RLock()
	defer netMu.RUnlock()
	prof := activeNetwork
	if prof.Name == "mainnet" && IsLocalMainnet() {
		prof.DefaultSeeds = []string{}
	} else if len(activeNetwork.DefaultSeeds) > 0 {
		prof.DefaultSeeds = make([]string, len(activeNetwork.DefaultSeeds))
		copy(prof.DefaultSeeds, activeNetwork.DefaultSeeds)
	}
	if len(activeNetwork.Checkpoints) > 0 {
		prof.Checkpoints = make(map[int]string, len(activeNetwork.Checkpoints))
		for k, v := range activeNetwork.Checkpoints {
			prof.Checkpoints[k] = v
		}
	}
	return prof
}

// CLINetworkConfig resolves effective network parameters for CLI and GUI tools [L3-8]
type CLINetworkConfig struct {
	NetworkProfile NetworkProfile
	RPCPort        string
	P2PPort        string
	DataDir        string
	DefaultSeeds   []string
	DaemonURL      string
}

// ResolveCLINetwork resolves the active profile and returns the derived ports, seeds, data dir, and default daemon URL [L3-8, L4-1]
func ResolveCLINetwork(networkName string) (CLINetworkConfig, error) {
	var prof NetworkProfile
	switch strings.ToLower(strings.TrimSpace(networkName)) {
	case "testnet", "armx-testnet-1", "":
		prof = TestnetProfile
	case "mainnet", "armx-mainnet-1":
		if !MainnetLaunched {
			allowTest := false
			if allowMainnetInTestsHook != nil {
				allowTest = allowMainnetInTestsHook()
			}
			if !allowTest && !IsLocalMainnet() {
				//lint:ignore ST1005 Exact user-specified error message required [L4-1]
				return CLINetworkConfig{}, fmt.Errorf("Mainnet has not been launched; please use -network testnet")
			}
		}
		prof = MainnetProfile
		if IsLocalMainnet() {
			prof.DefaultSeeds = []string{}
		}
	case "soak", "armx-soak-1", "test":
		prof = SoakProfile
	case "regtest", "armx-regtest-1":
		prof = RegtestProfile
	default:
		return CLINetworkConfig{}, fmt.Errorf("unknown network profile: %s (supported: testnet, mainnet, regtest, soak)", networkName)
	}

	dataDir := prof.Name

	seeds := make([]string, len(prof.DefaultSeeds))
	copy(seeds, prof.DefaultSeeds)

	return CLINetworkConfig{
		NetworkProfile: prof,
		RPCPort:        prof.RPCPort,
		P2PPort:        prof.P2PPort,
		DataDir:        dataDir,
		DefaultSeeds:   seeds,
		DaemonURL:      "http://127.0.0.1:" + prof.RPCPort,
	}, nil
}
