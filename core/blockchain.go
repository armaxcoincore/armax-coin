package core

import (
	"bytes"
	"context"
	cryptoRand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armaxcoincore/armax-coin/armaxhash"
	"github.com/armaxcoincore/armax-coin/internal/powjob"
	bolt "go.etcd.io/bbolt"
)

const (
	MaxMempoolSize       = 5000
	MaxBlockTransactions = 1000                          // Maximum transactions allowed in a single block (including coinbase)
	MaxBlockSize         = 2_000_000                     // 2 MB maximum serialized block size [P2-4]
	MaxTxSize            = 20_000                        // 20 KB maximum serialized transaction size [P2-4]
	CoinUnit             = int64(100_000_000)            // 1 ARMX = 100,000,000 Armoids (8 decimal places)
	MaxSupply            = int64(126_000_000) * CoinUnit // 126 Million ARMX Cap [D-01]
	HalvingInterval      = 1_050_000                     // Reward cuts in half every 1,050,000 blocks (~4 years on 120s blocks) [D-01]
	InitialReward        = int64(60) * CoinUnit          // Starting block reward: 60 ARMX (6,000,000,000 Armoids) [D-01]
	MinRelayFee          = int64(1000)                   // Minimum relay fee: 1,000 Armoids (0.00001000 ARMX) [C-16]
	MaxTxsPerSender      = 25                            // Maximum unconfirmed pending mempool txs per sender [C-16]
	CoinbaseMaturity     = 100                           // Standard Coinbase maturity: 100 block confirmations required before coinbase rewards can be spent
)

const (
	// TxRejectInvalidSignature is the AddTransaction message for a well-formed transaction whose
	// signature does not verify. No node that checked the transaction would relay it.
	TxRejectInvalidSignature = "Rejected: Digital signature is invalid"
	// TxRejectNoncePrefix starts the AddTransaction message for a transaction that passed every check
	// up to the nonce, which is not the sender's next one.
	TxRejectNoncePrefix = "Rejected: Invalid transaction nonce"
)

type Blockchain struct {
	Chain            []Block                  `json:"chain"`
	Difficulty       int                      `json:"difficulty"`
	Mempool          []Transaction            `json:"mempool"`
	BlockReward      int64                    `json:"block_reward"`
	StoragePath      string                   `json:"-"`
	State            *StateManager            `json:"-"`
	cachedSupply     int64                    `json:"-"`
	cachedTotalTx    int64                    `json:"-"` // [N-21] O(1) cached cumulative transaction count
	cachedWork       *big.Int                 `json:"-"`
	db               *bolt.DB                 `json:"-"` // guarded by dbMu
	dbMu             sync.RWMutex             `json:"-"` // guards db, storeFailed and dbClosed; held (read) for a whole View/Update; acquired after Lock
	dbClosed         bool                     `json:"-"` // set by Close; the store is never reopened afterwards
	undoLock         sync.RWMutex             `json:"-"` // protects undoHistory [HIGH-01]
	undoHistory      map[int]*BlockUndoRecord `json:"-"`
	reorgMu          sync.Mutex               `json:"-"` // serializes ResolveFork so undo rollbacks never interleave; acquired before Lock
	storeFailed      bool                     `json:"-"` // guarded by dbMu
	pendingLock      sync.RWMutex             `json:"-"`
	pendingSpent     map[string]int64         `json:"-"`
	pendingCount     map[string]int64         `json:"-"`
	txsPerSender     map[string]int           `json:"-"`
	CoinbaseMaturity int                      `json:"-"` // Required confirmations for coinbase maturity
	MiningThreads    int                      `json:"-"`
	MiningHashrate   uint64                   `json:"-"` // atomic float64 bits of hashes per second
	Lock             sync.RWMutex             `json:"-"`
}

// SetMiningHashrate atomically updates current hashrate in hashes per second
func (bc *Blockchain) SetMiningHashrate(hps float64) {
	atomic.StoreUint64(&bc.MiningHashrate, math.Float64bits(hps))
}

// GetMiningHashrate atomically retrieves current hashrate in hashes per second
func (bc *Blockchain) GetMiningHashrate() float64 {
	bits := atomic.LoadUint64(&bc.MiningHashrate)
	return math.Float64frombits(bits)
}

// Close closes the underlying persistent bbolt store handle if opened [C-25]. It waits for
// in-flight store queries to finish, and afterwards store lookups fail instead of reopening the
// database file.
func (bc *Blockchain) Close() error {
	bc.Lock.Lock()
	defer bc.Lock.Unlock()
	bc.dbMu.Lock()
	defer bc.dbMu.Unlock()
	bc.dbClosed = true
	if bc.db != nil {
		err := bc.db.Close()
		bc.db = nil
		return err
	}
	return nil
}

// NewBlockchainWithError initializes a blockchain using the configured DB path.
func NewBlockchainWithError(difficulty int) (*Blockchain, error) {
	return NewBlockchainWithStoragePath(difficulty, "")
}

// NewBlockchainWithStoragePath initializes or loads a blockchain from an
// explicit database path. An empty path uses the configured default path.
func NewBlockchainWithStoragePath(difficulty int, storagePath string) (*Blockchain, error) {
	if storagePath == "" {
		storagePath = GetDBPath()
	}

	loaded, found, err := loadBlockchainFromPath(storagePath)
	if err != nil {
		return nil, fmt.Errorf("failed to load blockchain from %q: %w", storagePath, err)
	}
	if found {
		loaded.AdjustDifficulty()
		loaded.BlockReward = loaded.GetBlockReward(len(loaded.Chain))
		// Stores written by older versions kept undo records outside the retention window forever.
		// The cleanup is best effort: a failure leaves the records for the next start.
		if n, err := loaded.pruneUndoBacklog(); err != nil {
			LogWarn(LogCategoryGeneral, "could not prune old undo records: %v", err)
		} else if n > 0 {
			LogInfo(LogCategoryGeneral, "pruned %d undo records outside the %d-block retention window", n, UndoRecordRetention)
		}
		return loaded, nil
	}

	mat := GetActiveNetwork().CoinbaseMaturity
	if mat <= 0 {
		mat = CoinbaseMaturity
	}

	bc := &Blockchain{
		Chain:            []Block{},
		Difficulty:       difficulty,
		Mempool:          []Transaction{},
		BlockReward:      InitialReward,
		StoragePath:      storagePath,
		State:            NewStateManager(),
		undoHistory:      make(map[int]*BlockUndoRecord),
		pendingSpent:     make(map[string]int64),
		pendingCount:     make(map[string]int64),
		txsPerSender:     make(map[string]int),
		CoinbaseMaturity: mat,
	}
	bc.State.CoinbaseMaturity = mat

	if err := bc.CreateGenesisBlock(); err != nil {
		return nil, fmt.Errorf("failed to initialize genesis block: %w", err)
	}
	if err := bc.SaveToFile(); err != nil {
		_ = bc.Close()
		return nil, fmt.Errorf("failed to persist initial blockchain to disk: %w", err)
	}
	return bc, nil
}

// NewBlockchain initializes a blockchain or loads an existing chain from local storage,
// and panics if storage cannot be opened. Production entry points should use OpenBlockchain [F4]
func NewBlockchain(difficulty int) *Blockchain {
	bc, err := OpenBlockchain(difficulty)
	if err != nil {
		panic(err.Error())
	}
	return bc
}

// OpenBlockchain initializes a new blockchain or loads an existing chain from local storage,
// returning an error instead of panicking when the database cannot be opened [F4]
func OpenBlockchain(difficulty int) (*Blockchain, error) {
	var bc *Blockchain
	var err error

	// Retry loop with exponential backoff to handle bbolt lock contention during concurrent tests
	for i := 0; i < 20; i++ {
		bc, err = NewBlockchainWithError(difficulty)
		if err == nil {
			return bc, nil
		}
		if strings.Contains(err.Error(), "timeout") {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		break
	}

	// In-memory fallback is strictly restricted to test environments or explicit regtest/ARMX_IN_MEMORY [T12]
	isExplicitInMemory := os.Getenv("ARMX_IN_MEMORY") == "1" || GetActiveNetwork().Name == "regtest"
	isTest := flag.Lookup("test.v") != nil
	if err != nil && strings.Contains(err.Error(), "timeout") && (isExplicitInMemory || isTest) {
		fmt.Printf("[!] Warning: bbolt store timeout encountered. Falling back to in-memory mode for test safety.\n")
		mat := GetActiveNetwork().CoinbaseMaturity
		if mat <= 0 {
			mat = CoinbaseMaturity
		}
		bc = &Blockchain{
			Chain:            []Block{},
			Difficulty:       difficulty,
			Mempool:          []Transaction{},
			BlockReward:      InitialReward,
			State:            NewStateManager(),
			undoHistory:      make(map[int]*BlockUndoRecord),
			pendingSpent:     make(map[string]int64),
			pendingCount:     make(map[string]int64),
			txsPerSender:     make(map[string]int),
			CoinbaseMaturity: mat,
			StoragePath:      "IN_MEMORY",
			storeFailed:      true,
		}
		bc.State.CoinbaseMaturity = mat
		_ = bc.CreateGenesisBlock()
		return bc, nil
	}

	if err != nil {
		return nil, fmt.Errorf("FATAL: failed to initialize blockchain database: %w", err)
	}
	return bc, nil
}

// MustNewBlockchain initializes a new blockchain or panics on error (intended for test fixtures) [F4]
func MustNewBlockchain(difficulty int) *Blockchain {
	return NewBlockchain(difficulty)
}

// CreateGenesisBlock initializes the chain with the canonical, hardcoded Genesis block
func (bc *Blockchain) CreateGenesisBlock() error {
	genesisBlock := GetGenesisBlock()
	bc.Chain = []Block{genesisBlock}
	mat := bc.GetCoinbaseMaturity()
	bc.State = NewStateManager()
	bc.State.CoinbaseMaturity = mat
	if bc.undoHistory == nil {
		bc.undoHistory = make(map[int]*BlockUndoRecord)
	}
	if err := bc.State.VerifyAndApplyBlock(&genesisBlock, InitialReward, mat); err != nil {
		return fmt.Errorf("genesis state application failed: %w", err)
	}
	bc.setCachedSupply(InitialReward)
	bc.cachedTotalTx = int64(len(genesisBlock.Transactions))
	bc.cachedWork = CalculateChainwork(bc.Chain)
	bc.pendingLock.Lock()
	bc.pendingSpent = make(map[string]int64)
	bc.pendingCount = make(map[string]int64)
	bc.txsPerSender = make(map[string]int)
	bc.pendingLock.Unlock()
	return nil
}

// GetNetworkID returns the immutable network identifier determined by the Genesis block of the chain [C-33]
func (bc *Blockchain) GetNetworkID() string {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.networkIDLocked()
}

// networkIDLocked returns the chain's network ID assuming bc.Lock is already held.
func (bc *Blockchain) networkIDLocked() string {
	if len(bc.Chain) > 0 {
		h := bc.Chain[0].Hash
		t := bc.Chain[0].Target
		if h == TestnetGenesisHash {
			return TestnetProfile.NetworkID
		}
		if h == GenesisHash {
			return MainnetProfile.NetworkID
		}
		if t == RegtestProfile.PowLimitHex || h == GetRegtestGenesisBlock().Hash {
			return RegtestProfile.NetworkID
		}
		if t == SoakProfile.PowLimitHex || h == GetSoakGenesisBlock().Hash {
			return SoakProfile.NetworkID
		}
	}
	return NetworkID()
}

// coinbaseMaturityForNetwork resolves the maturity required for a chain of chainNetID.
// Cross-profile validation always uses the chain's canonical profile maturity so the global active
// profile cannot leak; same-network chains continue to honor an explicit bc.CoinbaseMaturity.
func (bc *Blockchain) coinbaseMaturityForNetwork(chainNetID string) int {
	mat := bc.GetCoinbaseMaturity()
	if prof, ok := ProfileForNetworkID(chainNetID); ok && prof.CoinbaseMaturity > 0 {
		if !strings.EqualFold(chainNetID, GetActiveNetwork().NetworkID) || bc.CoinbaseMaturity <= 0 {
			mat = prof.CoinbaseMaturity
		}
	}
	return mat
}

// GetTotalTransactions returns the cumulative transaction count in O(1) [N-21]
func (bc *Blockchain) GetTotalTransactions() int64 {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.cachedTotalTx
}

// RebuildState recalculates the complete account state from the Genesis block in O(n) with proper thread locking
func (bc *Blockchain) RebuildState() error {
	bc.Lock.Lock()
	defer bc.Lock.Unlock()

	chainNetID := bc.networkIDLocked()
	mat := bc.coinbaseMaturityForNetwork(chainNetID)
	bc.State = NewStateManager()
	bc.State.CoinbaseMaturity = mat
	bc.State.addressNetID = chainNetID
	var runningSupply int64 = 0
	var totalTxs int64 = 0
	for i := 0; i < len(bc.Chain); i++ {
		b := &bc.Chain[i]
		reward := CalculateBlockRewardGivenSupply(b.Index, runningSupply)
		if err := bc.State.VerifyAndApplyBlock(b, reward, mat); err != nil {
			return fmt.Errorf("block #%d state failure: %w", b.Index, err)
		}
		minted := BlockMintedSubsidy(b, reward)
		runningSupply += minted
		if runningSupply > MaxSupply {
			runningSupply = MaxSupply
		}
		totalTxs += int64(len(b.Transactions))
	}
	bc.setCachedSupply(runningSupply)
	bc.cachedTotalTx = totalTxs
	bc.cachedWork = CalculateChainwork(bc.Chain)
	bc.CleanMempoolLocked()
	return nil
}

// CalculateBlockRewardGivenSupply computes block reward based on block index and current circulating supply in O(1)
func CalculateBlockRewardGivenSupply(blockIndex int, currentSupply int64) int64 {
	if blockIndex < 0 {
		return 0
	}
	if currentSupply < 0 {
		currentSupply = 0
	}
	halvings := blockIndex / HalvingInterval
	if halvings >= 64 {
		return 0
	}
	reward := InitialReward >> halvings
	if currentSupply >= MaxSupply {
		return 0
	}
	if currentSupply+reward > MaxSupply {
		return MaxSupply - currentSupply
	}
	return reward
}

// GetBlockReward calculates the deterministic block reward with halving schedule and supply cap in O(1) [C-28, C-34]
func (bc *Blockchain) GetBlockReward(blockIndex int) int64 {
	return CalculateBlockRewardGivenSupply(blockIndex, atomic.LoadInt64(&bc.cachedSupply))
}

// setCachedSupply updates the cached circulating supply. Writers hold bc.Lock for writing; the
// store is atomic because GetCirculatingSupply and GetBlockReward read it without bc.Lock.
func (bc *Blockchain) setCachedSupply(v int64) {
	atomic.StoreInt64(&bc.cachedSupply, v)
}

// GetBlockRewardForChain calculates the block reward for a specific chain at blockIndex
func GetBlockRewardForChain(chain []Block, blockIndex int) int64 {
	circulating := CalculateCirculatingSupply(chain)
	return CalculateBlockRewardGivenSupply(blockIndex, circulating)
}

// GetCirculatingSupply returns the cached cumulative gross newly minted ARMX subsidy (in base units)
// in O(1) [C-28, C-34]. If a miner underclaims below a block's total transaction fees (burning fees),
// BlockMintedSubsidy clamps the coinbase contribution to zero rather than subtracting burned fees, so
// this value represents gross minted subsidy (>= net spendable account balances when fees were burned).
func (bc *Blockchain) GetCirculatingSupply() int64 {
	return atomic.LoadInt64(&bc.cachedSupply)
}

// CalculateCirculatingSupply deterministically sums the block rewards of a chain without counting recycled fees
func CalculateCirculatingSupply(chain []Block) int64 {
	var total int64 = 0
	for i := range chain {
		block := &chain[i]
		if block.Index < 0 {
			continue
		}
		maxReward := CalculateBlockRewardGivenSupply(block.Index, total)
		minted := maxReward
		if len(block.Transactions) > 0 {
			minted = BlockMintedSubsidy(block, maxReward)
		}
		if total+minted > MaxSupply {
			total = MaxSupply
			break
		}
		total += minted
	}
	return total
}

// BlockMintedSubsidy returns the gross newly minted subsidy credited by the block's coinbase
// transaction(s), deducting transaction fees recycled from senders [HIGH-04]. When a miner claims
// less than a block's total fees (burning fees), tx[0]'s contribution is clamped to 0 rather than
// negative, so summing BlockMintedSubsidy tracks gross newly minted subsidy rather than net
// circulating supply after fee burns.
func BlockMintedSubsidy(b *Block, maxAllowedReward int64) int64 {
	if b == nil || len(b.Transactions) == 0 {
		return 0
	}
	// A validated block in the treasury split window carries tx[1]; it is newly minted subsidy
	// too, and fees are only paid by the user transactions after it.
	userStart := 1
	var treasuryMinted int64
	if len(b.Transactions) > 1 && isTreasuryCoinbaseShape(&b.Transactions[1]) {
		userStart = 2
		treasuryMinted = b.Transactions[1].Amount
	}
	var fees int64 = 0
	for _, tx := range b.Transactions[userStart:] {
		fees += tx.Fee
	}
	minted := treasuryMinted
	if coinbaseAmount := b.Transactions[0].Amount; coinbaseAmount > fees {
		minted += coinbaseAmount - fees
	}
	if minted <= 0 {
		return 0
	}
	if maxAllowedReward >= 0 && minted > maxAllowedReward {
		return maxAllowedReward
	}
	return minted
}

// GetLatestBlock returns the most recent block in the chain thread-safely
func (bc *Blockchain) GetLatestBlock() Block {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetLatestBlockUnsafe()
}

// GetLatestBlockUnsafe returns the latest block assuming lock is already held
func (bc *Blockchain) GetLatestBlockUnsafe() Block {
	if len(bc.Chain) == 0 {
		return Block{}
	}
	return bc.Chain[len(bc.Chain)-1]
}

// GetHeight returns the top block index thread-safely
func (bc *Blockchain) GetHeight() int {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetHeightUnsafe()
}

// GetHeightUnsafe returns the top block index assuming lock is already held
func (bc *Blockchain) GetHeightUnsafe() int {
	if len(bc.Chain) == 0 {
		return 0
	}
	return len(bc.Chain) - 1
}

// GetBalance returns the confirmed balance on the blockchain for a given address.
// It holds bc.Lock for reading so concurrent state swaps (ValidateAndAddBlock, ResolveFork,
// RebuildState) cannot race on bc.State; callers that already hold bc.Lock use GetBalanceLocked.
func (bc *Blockchain) GetBalance(address string) int64 {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetBalanceLocked(address)
}

// GetBalanceLocked is GetBalance for callers that already hold bc.Lock (read or write).
func (bc *Blockchain) GetBalanceLocked(address string) int64 {
	if bc.State == nil {
		return 0
	}
	return bc.State.GetBalance(address)
}

// GetAccountNonce returns the confirmed transaction nonce for an address.
// It holds bc.Lock for reading; callers that already hold bc.Lock use GetAccountNonceLocked.
func (bc *Blockchain) GetAccountNonce(address string) int64 {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetAccountNonceLocked(address)
}

// GetAccountNonceLocked is GetAccountNonce for callers that already hold bc.Lock (read or write).
func (bc *Blockchain) GetAccountNonceLocked(address string) int64 {
	if bc.State == nil {
		return 0
	}
	return bc.State.GetNonce(address)
}

// GetPendingBalance calculates the available balance after deducting pending mempool transactions in O(1).
// It holds bc.Lock for reading so a block commit cannot land between reading the confirmed balance
// and the pending deductions; callers that already hold bc.Lock use GetPendingBalanceLocked.
func (bc *Blockchain) GetPendingBalance(address string) int64 {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetPendingBalanceLocked(address)
}

// GetPendingBalanceLocked is GetPendingBalance for callers that hold bc.Lock (read or write).
func (bc *Blockchain) GetPendingBalanceLocked(address string) int64 {
	balance := bc.GetBalanceLocked(address)
	sHex, err := AddressToHex(address)
	if err == nil {
		bc.pendingLock.RLock()
		if bc.pendingSpent != nil {
			balance -= bc.pendingSpent[sHex]
		}
		bc.pendingLock.RUnlock()
	}
	return balance
}

// GetPendingNonce calculates the current pending nonce count for an account in O(1). It holds
// bc.Lock for reading; callers that already hold bc.Lock use GetPendingNonceLocked.
func (bc *Blockchain) GetPendingNonce(address string) int64 {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetPendingNonceLocked(address)
}

// GetPendingNonceLocked is GetPendingNonce for callers that hold bc.Lock (read or write).
func (bc *Blockchain) GetPendingNonceLocked(address string) int64 {
	nonce := bc.GetAccountNonceLocked(address)
	sHex, err := AddressToHex(address)
	if err == nil {
		bc.pendingLock.RLock()
		if bc.pendingCount != nil {
			nonce += bc.pendingCount[sHex]
		}
		bc.pendingLock.RUnlock()
	}
	return nonce
}

// GetCoinbaseMaturity returns the required confirmations before coinbase rewards can be spent [L4-10-a]
func (bc *Blockchain) GetCoinbaseMaturity() int {
	if bc.CoinbaseMaturity > 0 {
		return bc.CoinbaseMaturity
	}
	if net := GetActiveNetwork(); net.CoinbaseMaturity > 0 {
		return net.CoinbaseMaturity
	}
	return CoinbaseMaturity
}

// GetImmatureBalance calculates total coinbase rewards with confirmations < CoinbaseMaturity [L4-10-a].
// It holds bc.Lock for reading; callers that already hold bc.Lock use GetImmatureBalanceLocked.
func (bc *Blockchain) GetImmatureBalance(address string) int64 {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetImmatureBalanceLocked(address)
}

// GetImmatureBalanceLocked is GetImmatureBalance for callers that hold bc.Lock (read or write).
func (bc *Blockchain) GetImmatureBalanceLocked(address string) int64 {
	maturity := bc.GetCoinbaseMaturity()
	if maturity <= 0 {
		return 0
	}
	chainLen := len(bc.Chain)
	if chainLen == 0 {
		return 0
	}
	currentHeight := chainLen - 1
	if bc.State != nil {
		return bc.State.GetImmatureBalance(address, currentHeight, maturity)
	}
	var immature int64 = 0
	startScan := currentHeight
	endScan := currentHeight - maturity + 1
	if endScan < 0 {
		endScan = 0
	}
	for i := startScan; i >= endScan; i-- {
		b := bc.Chain[i]
		// tx[0] is the miner coinbase; while the Treasury split is active tx[1] is the Treasury
		// coinbase, which matures the same way (see StateManager.applyBlock).
		coinbases := FirstUserTxIndex(b.Index)
		if coinbases > len(b.Transactions) {
			coinbases = len(b.Transactions)
		}
		for _, cb := range b.Transactions[:coinbases] {
			if (cb.Sender == "SYSTEM" || cb.Sender == "COINBASE") && MatchAddress(cb.Recipient, address) {
				confs := currentHeight - b.Index + 1
				if confs < maturity {
					immature += cb.Amount
				}
			}
		}
	}
	return immature
}

// GetSpendableBalance calculates the available balance after deducting pending mempool transactions
// and immature coinbase rewards. It holds bc.Lock for reading; callers that already hold bc.Lock use
// GetSpendableBalanceLocked.
func (bc *Blockchain) GetSpendableBalance(address string) int64 {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetSpendableBalanceLocked(address)
}

// GetSpendableBalanceLocked is GetSpendableBalance for callers that hold bc.Lock (read or write).
func (bc *Blockchain) GetSpendableBalanceLocked(address string) int64 {
	pending := bc.GetPendingBalanceLocked(address)
	immature := bc.GetImmatureBalanceLocked(address)
	spendable := pending - immature
	if spendable < 0 {
		return 0
	}
	return spendable
}

// CalculateMinMempoolFee computes the dynamic mempool minimum relay fee based on transaction byte size:
// fee minimum = MinRelayFee * ceil(tx.Size() / 1000) [P2-4]
func CalculateMinMempoolFee(txSize int) int64 {
	kb := (txSize + 999) / 1000
	if kb < 1 {
		kb = 1
	}
	return MinRelayFee * int64(kb)
}

// AddTransaction enforces security validation, mempool size limits, and appends valid transactions
func (bc *Blockchain) AddTransaction(tx Transaction) (bool, string) {
	// 1. Block external SYSTEM transaction spoofing
	if strings.EqualFold(tx.Sender, "SYSTEM") {
		return false, "Rejected: SYSTEM transactions can only be generated internally by the protocol"
	}

	// 2. Validate transfer amount and minimum relay fee [C-16, P2-4]
	if tx.Amount <= 0 {
		return false, "Rejected: Transaction amount must be greater than 0"
	}

	preNextHeight := 1
	if h := bc.GetHeight(); h >= 0 {
		preNextHeight = h + 1
	}
	preFeeSize := FeeEffectiveTxSize(&tx, preNextHeight)
	minMempoolFee := CalculateMinMempoolFee(preFeeSize)
	if tx.Fee < minMempoolFee {
		return false, fmt.Sprintf("Rejected: Transaction fee %d is below required relay fee (%d Armoids for %d bytes)", tx.Fee, minMempoolFee, preFeeSize)
	}

	if tx.Amount > MaxSupply {
		return false, fmt.Sprintf("Rejected: Amount exceeds maximum supply cap (%d Armoids)", MaxSupply)
	}
	if tx.Fee > MaxSupply {
		return false, fmt.Sprintf("Rejected: Fee value is unreasonably large (max %d Armoids)", MaxSupply)
	}

	senderHex, err := AddressToHex(tx.Sender)
	if err != nil {
		return false, fmt.Sprintf("Rejected: Invalid sender address format: %v", err)
	}

	recipHex, err := AddressToHex(tx.Recipient)
	if err != nil {
		return false, fmt.Sprintf("Rejected: Invalid recipient address format: %v", err)
	}
	if senderHex == recipHex {
		return false, "Rejected: Self-transfer transactions are prohibited"
	}

	if GetActiveNetwork().IsMainnet {
		if err := tx.ValidateCanonicalHex(); err != nil {
			return false, fmt.Sprintf("Rejected: %v", err)
		}
	}

	// 3. Cryptographic Signature verification (ML-DSA-65 NIST FIPS 204) before taking write lock [T5]
	if err := tx.VerifyWithError(); err != nil {
		if errors.Is(err, ErrInvalidTxSignature) {
			return false, TxRejectInvalidSignature
		}
		return false, "Rejected: Digital signature is invalid or does not match public key"
	}

	// Stateful validation and mempool modifications under global write lock [T5]
	bc.Lock.Lock()
	defer bc.Lock.Unlock()

	nextHeight := 1
	if len(bc.Chain) > 0 {
		nextHeight = bc.Chain[len(bc.Chain)-1].Index + 1
	}
	if err := checkMultisigActivation(&tx, nextHeight); err != nil {
		return false, fmt.Sprintf("Rejected: %v", err)
	}
	txEffSize := EffectiveTxSize(&tx, nextHeight)
	if txEffSize <= 0 || txEffSize > MaxTxSize {
		return false, fmt.Sprintf("Rejected: Transaction effective size (%d bytes) exceeds MaxTxSize (%d bytes)", txEffSize, MaxTxSize)
	}
	txFeeSize := FeeEffectiveTxSize(&tx, nextHeight)
	if minFeeLocked := CalculateMinMempoolFee(txFeeSize); tx.Fee < minFeeLocked {
		return false, fmt.Sprintf("Rejected: Transaction fee %d is below required relay fee (%d Armoids for %d bytes)", tx.Fee, minFeeLocked, txFeeSize)
	}

	// 4. Rate-limit unconfirmed pending transactions per sender [C-16, C-20]
	bc.pendingLock.RLock()
	senderPendingCount := 0
	if bc.txsPerSender != nil {
		senderPendingCount = bc.txsPerSender[senderHex]
	}
	bc.pendingLock.RUnlock()
	if senderPendingCount >= MaxTxsPerSender {
		return false, fmt.Sprintf("Rejected: Sender has exceeded maximum unconfirmed pending transactions (%d)", MaxTxsPerSender)
	}

	// 5. Balance validation including fee and Coinbase maturity (prevent double-spending and immature spend)
	totalCost := tx.Amount + tx.Fee
	spendable := bc.GetSpendableBalanceLocked(tx.Sender)
	if spendable < totalCost {
		immature := bc.GetImmatureBalanceLocked(tx.Sender)
		if immature > 0 {
			return false, fmt.Sprintf("Rejected: Insufficient spendable balance (Spendable: %d, Immature: %d [< %d confirmations], Required: %d with fee)",
				spendable, immature, bc.GetCoinbaseMaturity(), totalCost)
		}
		return false, fmt.Sprintf("Rejected: Insufficient balance (Available: %d, Required: %d with fee)", spendable, totalCost)
	}

	// 6. Nonce sequence validation (strictly sequential: next tx must be currentPendingNonce + 1)
	expectedNonce := bc.GetPendingNonceLocked(tx.Sender) + 1
	if tx.Nonce != expectedNonce {
		return false, fmt.Sprintf(TxRejectNoncePrefix+" (Expected: %d, Got: %d)", expectedNonce, tx.Nonce)
	}

	// 7. Mempool capacity protection with tail-only fee eviction [C-16, C-21]
	// Eviction occurs strictly AFTER full validation to ensure invalid txs cannot evict honest ones.
	// Only tail transactions (highest nonce per sender) of OTHER senders are eligible for eviction so
	// admitting N+1 can never evict the incoming sender's own prerequisite nonce N transaction.
	if len(bc.Mempool) >= MaxMempoolSize {
		tailIndices := make(map[string]int) // senderHex -> index in Mempool
		for i, mTx := range bc.Mempool {
			sHex, err := AddressToHex(mTx.Sender)
			if err != nil || sHex == senderHex {
				continue
			}
			if prevIdx, ok := tailIndices[sHex]; !ok {
				tailIndices[sHex] = i
			} else if mTx.Nonce > bc.Mempool[prevIdx].Nonce {
				tailIndices[sHex] = i
			}
		}

		minTailIdx := -1
		var minTailFee int64 = tx.Fee
		for _, idx := range tailIndices {
			mTx := bc.Mempool[idx]
			if mTx.Fee < minTailFee {
				minTailFee = mTx.Fee
				minTailIdx = idx
			}
		}

		if minTailIdx == -1 {
			return false, "Rejected: Mempool is full and no lower-fee tail transaction can be evicted"
		}

		// Evict the tail transaction and re-sync tracking maps
		bc.Mempool = append(bc.Mempool[:minTailIdx], bc.Mempool[minTailIdx+1:]...)
		bc.CleanMempoolLocked()
	}

	bc.Mempool = append(bc.Mempool, tx)
	bc.pendingLock.Lock()
	if bc.pendingSpent == nil {
		bc.pendingSpent = make(map[string]int64)
		bc.pendingCount = make(map[string]int64)
		bc.txsPerSender = make(map[string]int)
	}
	bc.pendingSpent[senderHex] += totalCost
	bc.pendingCount[senderHex]++
	bc.txsPerSender[senderHex]++
	bc.pendingLock.Unlock()

	return true, "Transaction is valid and added to mempool"
}

// CleanMempoolLocked re-validates and prunes invalid/exhausted transactions from the mempool.
// Callers must hold bc.Lock.
func (bc *Blockchain) CleanMempoolLocked() int {
	var validMempool []Transaction
	purgedCount := 0

	runningBalances := make(map[string]int64)
	expectedNonces := make(map[string]int64)

	seenTx := make(map[string]struct{})

	for _, tx := range bc.Mempool {
		// 1. Transaction hash deduplication [F6]
		txHash := tx.HashHex()
		if _, seen := seenTx[txHash]; seen {
			purgedCount++
			continue
		}

		// 2. Structural sanity checks [F6]
		if tx.Amount <= 0 || tx.Fee < 0 {
			purgedCount++
			continue
		}

		// 3. Address format and canonical self-transfer validation [F6-PERF]
		senderHex, err := AddressToHex(tx.Sender)
		if err != nil {
			purgedCount++
			continue
		}
		recipHex, err := AddressToHex(tx.Recipient)
		if err != nil {
			purgedCount++
			continue
		}
		if senderHex == recipHex {
			purgedCount++
			continue
		}

		// 4. Address format and post-reorg account state validation [F6]
		if _, ok := runningBalances[senderHex]; !ok {
			immature := bc.GetImmatureBalanceLocked(tx.Sender)
			spendable := bc.GetBalanceLocked(tx.Sender) - immature
			if spendable < 0 {
				spendable = 0
			}
			runningBalances[senderHex] = spendable
			expectedNonces[senderHex] = bc.GetAccountNonceLocked(tx.Sender) + 1
		}

		totalCost := tx.Amount + tx.Fee
		if tx.Nonce != expectedNonces[senderHex] || runningBalances[senderHex] < totalCost {
			purgedCount++
			continue
		}

		runningBalances[senderHex] -= totalCost
		expectedNonces[senderHex]++
		seenTx[txHash] = struct{}{}
		validMempool = append(validMempool, tx)
	}

	bc.Mempool = validMempool

	// Rebuild O(1) mempool tracking maps keyed by canonical hex [C-15, C-16, C-20]
	bc.pendingLock.Lock()
	bc.pendingSpent = make(map[string]int64)
	bc.pendingCount = make(map[string]int64)
	bc.txsPerSender = make(map[string]int)
	for _, tx := range validMempool {
		sHex, err := AddressToHex(tx.Sender)
		if err == nil {
			bc.pendingSpent[sHex] += (tx.Amount + tx.Fee)
			bc.pendingCount[sHex]++
			bc.txsPerSender[sHex]++
		}
	}
	bc.pendingLock.Unlock()

	return purgedCount
}

// CleanMempool thread-safely prunes invalid transactions from the mempool
func (bc *Blockchain) CleanMempool() int {
	bc.Lock.Lock()
	defer bc.Lock.Unlock()
	return bc.CleanMempoolLocked()
}

var (
	miningDeterministicRaceHookMu sync.Mutex
	miningDeterministicRaceHook   func(recordErr func(error))
)

// SetMiningDeterministicRaceHookForTesting installs a deterministic synchronization hook for MineBlockContext tests.
// The hook is called when a winning block is received on resultChan before worker cancellation and barrier wait.
func SetMiningDeterministicRaceHookForTesting(hook func(recordErr func(error))) func() {
	miningDeterministicRaceHookMu.Lock()
	prev := miningDeterministicRaceHook
	miningDeterministicRaceHook = hook
	miningDeterministicRaceHookMu.Unlock()
	return func() {
		miningDeterministicRaceHookMu.Lock()
		miningDeterministicRaceHook = prev
		miningDeterministicRaceHookMu.Unlock()
	}
}

// SelectCandidateTransactionsLocked simulates mempool transactions against a state overlay
// and returns valid candidate transactions along with their total fees [C-20].
// Callers must hold bc.Lock (at least RLock).
func (bc *Blockchain) SelectCandidateTransactionsLocked(maxTxs int, maxBytes int) ([]Transaction, int64) {
	nextHeight := 1
	if len(bc.Chain) > 0 {
		nextHeight = bc.Chain[len(bc.Chain)-1].Index + 1
	}
	binaryActive := IsBlockBinarySizeActive(nextHeight)

	if maxTxs <= 0 || maxTxs > MaxBlockTransactions-1 {
		maxTxs = MaxBlockTransactions - 1
	}
	if binaryActive {
		if maxBytes <= 0 || maxBytes > MaxBlockSize {
			maxBytes = MaxBlockSize
		}
	} else {
		if maxBytes <= 0 || maxBytes > MaxBlockSize-50000 {
			maxBytes = MaxBlockSize - 50000
		}
	}

	var validTxs []Transaction
	var totalFees int64
	currentSize := 1000 // header and coinbase margin for legacy JSON sizing
	if binaryActive {
		currentSize = 258 // 194B canonical header + 64B framed Coinbase tx
	}

	// An account is loaded completely when it first appears, whether as sender or as recipient: a
	// recipient can be the sender of a later transaction in the same block.
	type simAccount struct{ balance, immature, nonce int64 }
	accounts := make(map[string]*simAccount)
	account := func(addrHex, address string) *simAccount {
		acc, ok := accounts[addrHex]
		if !ok {
			acc = &simAccount{
				balance:  bc.GetBalanceLocked(address),
				immature: bc.GetImmatureBalanceLocked(address),
				nonce:    bc.GetAccountNonceLocked(address),
			}
			accounts[addrHex] = acc
		}
		return acc
	}
	seenHashes := make(map[string]struct{}, len(bc.Mempool))

	for _, tx := range bc.Mempool {
		if len(validTxs) >= maxTxs {
			break
		}
		txSize := EffectiveTxSize(&tx, nextHeight)
		stepSize := txSize
		if binaryActive {
			stepSize = 4 + txSize // 4-byte uint32 LE framing per tx in binary block
		} else if tx.SigAlg == SigAlgMultisigMLDSA65 {
			stepSize = tx.Size() // multisig MaxTxSize uses binary size, but a JSON-sized block counts JSON
		}
		if txSize > MaxTxSize || currentSize+stepSize > maxBytes {
			continue
		}
		if checkMultisigActivation(&tx, nextHeight) != nil {
			continue
		}
		txHash := tx.HashHex()
		if _, dup := seenHashes[txHash]; dup {
			continue
		}
		if !tx.Verify() {
			continue
		}
		senderHex, err := AddressToHex(tx.Sender)
		if err != nil {
			continue
		}
		recipHex, err := AddressToHex(tx.Recipient)
		if err != nil || strings.EqualFold(senderHex, recipHex) {
			continue
		}

		sender, recipient := account(senderHex, tx.Sender), account(recipHex, tx.Recipient)
		totalCost := tx.Amount + tx.Fee
		if tx.Nonce != sender.nonce+1 || sender.balance-sender.immature < totalCost ||
			recipient.balance > MaxSupply-tx.Amount {
			continue
		}

		sender.balance -= totalCost
		sender.nonce = tx.Nonce
		recipient.balance += tx.Amount

		seenHashes[txHash] = struct{}{}
		currentSize += stepSize
		totalFees += tx.Fee
		validTxs = append(validTxs, tx)
	}

	return validTxs, totalFees
}

// MiningJob represents an immutable, thread-safe snapshot of a mining round candidate block [F-01, F-02].
// Every worker receives an immutable pointer to the active MiningJob. When consensus
// conditions or emergency targets transition (e.g. crossing the 1,200s TEDR boundary),
// a new MiningJob is instantiated with an incremented JobVersion, preventing race conditions.
type MiningJob struct {
	JobVersion     uint64
	Index          int
	MinTimestamp   int64
	MaxTimestamp   int64
	PrevHash       string
	TargetHex      string
	ExpectedTarget *big.Int
	TargetBytes    [32]byte
	PrefixBytes    []byte
	SuffixBytes    []byte
}

// MaxMiningThreadsCap is the absolute upper bound on concurrent CPU mining workers.
const MaxMiningThreadsCap = 256

func maxAllowedMiningThreadsForCPU(numCPU int) int {
	if numCPU < 1 {
		return 1
	}
	if numCPU > MaxMiningThreadsCap/4 {
		return MaxMiningThreadsCap
	}
	limit := numCPU * 4
	if limit > MaxMiningThreadsCap {
		return MaxMiningThreadsCap
	}
	return limit
}

// MaxAllowedMiningThreads returns a safe upper bound on concurrent mining workers,
// bounded within [1, MaxMiningThreadsCap] to prevent excessive memory and goroutine allocation.
func MaxAllowedMiningThreads() int {
	return maxAllowedMiningThreadsForCPU(runtime.NumCPU())
}

// MineBlockContext mines a new block including miner reward, transaction fees, and mempool transactions
// with context cancellation and stale-block detection support.
func (bc *Blockchain) MineBlockContext(ctx context.Context, minerAddress string, threadCount ...int) (Block, error) {
	bc.Lock.Lock()

	// 1. Purge stale/invalid transactions from mempool before assembly [C-20]
	bc.CleanMempoolLocked()

	prevBlock := bc.GetLatestBlockUnsafe()
	currentBlockReward := bc.GetBlockReward(prevBlock.Index + 1)
	bc.BlockReward = currentBlockReward

	// [C-22, C1, C2] Miner sets timestamp = max(now, MinValidTimestamp) to ensure a valid block
	minTs := MinValidTimestamp(bc.Chain, &prevBlock, prevBlock.Index+1)
	now := minerNowUnix()
	if now < minTs {
		if minTs-now >= 10 {
			fmt.Printf("[Mining] Block #%d timestamp forced to minimum valid %d (local clock %d is %ds behind); check NTP\n",
				prevBlock.Index+1, minTs, now, minTs-now)
		}
		now = minTs
	}

	target := CalculateExpectedTargetForCandidate(bc.Chain, prevBlock.Index+1, now)

	// 2. Simulate transactions against state overlay to discard invalid ones [C-20]
	maxCandidateBytes := MaxBlockSize - 50000
	if IsBlockBinarySizeActive(prevBlock.Index + 1) {
		maxCandidateBytes = MaxBlockSize
	}
	height := prevBlock.Index + 1
	coinbaseTxs := 1
	var treasuryShare int64
	if IsTreasurySplitActive(height) {
		coinbaseTxs = 2
		treasuryShare = TreasuryShare(currentBlockReward)
		maxCandidateBytes -= 128 // framed tx[1] treasury coinbase
	}
	validTxsToMine, totalFees := bc.SelectCandidateTransactionsLocked(MaxBlockTransactions-coinbaseTxs, maxCandidateBytes)

	rewardTx := Transaction{
		Sender:    "SYSTEM",
		SenderPub: "",
		Recipient: minerAddress,
		Amount:    currentBlockReward - treasuryShare + totalFees,
		Fee:       0,
		Nonce:     int64(height), // [C-26] Coinbase nonce equals block height
		Signature: "REWARD_SIG",
	}

	txsToMine := []Transaction{rewardTx}
	if coinbaseTxs == 2 {
		txsToMine = append(txsToMine, NewTreasuryCoinbase(height, currentBlockReward))
	}
	txsToMine = append(txsToMine, validTxsToMine...)
	newBlock := *NewBlock(txsToMine, prevBlock.Hash, prevBlock.Index+1, minerAddress, target)
	newBlock.Timestamp = now
	// Randomize starting nonce (32-bit safe integer) so concurrent mining workers explore non-overlapping partitions
	var startNonce int64
	var nonceBytes [4]byte
	if _, err := io.ReadFull(cryptoRand.Reader, nonceBytes[:]); err == nil {
		startNonce = int64(binary.BigEndian.Uint32(nonceBytes[:]))
	}
	threads := bc.MiningThreads
	if len(threadCount) > 0 && threadCount[0] > 0 {
		threads = threadCount[0]
	}
	if threads <= 0 {
		if envStr := os.Getenv("ARMX_MINING_THREADS"); envStr != "" {
			if n, err := strconv.Atoi(envStr); err == nil && n > 0 {
				threads = n
			}
		}
	}
	if threads <= 0 {
		threads = runtime.NumCPU()
	}
	if threads < 1 {
		threads = 1
	}
	if maxThreads := MaxAllowedMiningThreads(); threads > maxThreads {
		threads = maxThreads
	}
	bc.Lock.Unlock()

	workerCtx, cancelWorkers := context.WithCancel(ctx)
	var stopState struct {
		stopped atomic.Bool
		_       [56]byte // isolate read-only stop flag from worker hash counter cache lines
	}
	stopWorkers := func() {
		stopState.stopped.Store(true)
		cancelWorkers()
	}
	defer stopWorkers()
	go func() {
		<-workerCtx.Done()
		stopState.stopped.Store(true)
	}()
	defer bc.SetMiningHashrate(0)

	const (
		mineBatchFast   int64 = 8192
		mineBatchArgon2 int64 = 16
		workerNonceSpan       = powjob.WorkerNonceSpan
	)

	type miningWorkerSlot struct {
		hashes uint64
		_      [56]byte // 64-byte cache line padding to avoid cross-core false sharing
	}
	slots := make([]miningWorkerSlot, threads)
	sumHashes := func() uint64 {
		var total uint64
		for i := range slots {
			total += atomic.LoadUint64(&slots[i].hashes)
		}
		return total
	}

	resultChan := make(chan Block, 1)
	errChan := make(chan error, threads)
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once

	recordError := func(err error) {
		if err == nil {
			return
		}
		errOnce.Do(func() {
			firstErr = err
			select {
			case errChan <- err:
			default:
			}
			stopWorkers()
		})
	}

	startTime := time.Now()
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		const emaAlpha = 0.3
		lastTick := startTime
		var lastTotal uint64
		var smoothedHps float64
		var emaInit bool
		for {
			select {
			case <-workerCtx.Done():
				return
			case <-ticker.C:
				nowTick := time.Now()
				curTotal := sumHashes()
				dt := nowTick.Sub(lastTick).Seconds()
				if dt > 0 {
					var delta uint64
					if curTotal >= lastTotal {
						delta = curTotal - lastTotal
					}
					instantHps := float64(delta) / dt
					if !emaInit || (smoothedHps == 0 && instantHps > 0) {
						smoothedHps = instantHps
						emaInit = true
					} else {
						smoothedHps = emaAlpha*instantHps + (1.0-emaAlpha)*smoothedHps
					}
					lastTotal = curTotal
					lastTick = nowTick
					bc.SetMiningHashrate(smoothedHps)
					if elapsed := int(nowTick.Sub(startTime).Seconds()); elapsed > 0 && elapsed%10 == 0 {
						fmt.Printf("[Mining] In progress for Block #%d: %d hashes (%.2f MH/s, %ds elapsed, %d threads)...\n",
							newBlock.Index, curTotal, smoothedHps/1_000_000.0, elapsed, threads)
					}
				}
			}
		}
	}()

	var activeJobVersion uint64 = 1
	var jobMu sync.RWMutex

	buildJobLocked := func(ver uint64, ts int64) (*MiningJob, error) {
		tgt := CalculateExpectedTargetWithParent(bc.Chain, &prevBlock, prevBlock.Index+1, ts)
		tb, err := armaxhash.BigIntToTarget(tgt)
		if err != nil {
			return nil, fmt.Errorf("invalid mining target: %w", err)
		}
		tgtHex := hex.EncodeToString(tb[:])

		maxTs := ts + MaxFutureTimestampSeconds(prevBlock.Index+1)
		if IsASERTActive(prevBlock.Index + 1) {
			asertLimit := ts + 15
			if asertLimit < maxTs {
				maxTs = asertLimit
			}
		}
		if IsAntiStallActive(prevBlock.Index+1) && ts-prevBlock.Timestamp < 1200 {
			tedrLimit := prevBlock.Timestamp + 1200
			if tedrLimit < maxTs {
				maxTs = tedrLimit
			}
		}

		pfx := powjob.HeaderPrefix(newBlock.Index, ts, newBlock.PrevHash, newBlock.MerkleRoot, newBlock.Miner)
		sfx := powjob.HeaderSuffix(tgtHex)

		return &MiningJob{
			JobVersion:     ver,
			Index:          newBlock.Index,
			MinTimestamp:   ts,
			MaxTimestamp:   maxTs,
			PrevHash:       prevBlock.Hash,
			TargetHex:      tgtHex,
			ExpectedTarget: tgt,
			TargetBytes:    tb,
			PrefixBytes:    pfx,
			SuffixBytes:    sfx,
		}, nil
	}

	bc.Lock.RLock()
	currentJob, err := buildJobLocked(activeJobVersion, now)
	bc.Lock.RUnlock()
	if err != nil {
		return Block{}, err
	}

	for w := 0; w < threads; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			if workerCtx.Err() != nil {
				return
			}

			jobMu.RLock()
			localJob := currentJob
			jobMu.RUnlock()

			b := newBlock
			b.Nonce = startNonce + int64(workerID)*workerNonceSpan
			b.Timestamp = localJob.MinTimestamp
			b.Target = localJob.TargetHex
			b.Difficulty = TargetToDifficulty(localJob.ExpectedTarget)

			targetBytes := localJob.TargetBytes

			powMode := powjob.ModeForActivation(IsArmaxHashV2Active(b.Index), IsArmaxHashActive(b.Index))
			netID := NetworkID()
			batchLimit := mineBatchFast
			if powMode == powjob.ArmaxHashV1 {
				batchLimit = mineBatchArgon2
			}

			hasher, err := powjob.NewHasher(netID, powMode, localJob.PrefixBytes, localJob.SuffixBytes)
			if err != nil {
				recordError(fmt.Errorf("mining hash computation failed: %w", err))
				return
			}

			var localBatch int64

			for {
				if powMode == powjob.ArmaxHashV1 && stopState.stopped.Load() {
					return
				}

				hashBytes, err := hasher.HashNonce(b.Nonce)
				if err != nil {
					recordError(fmt.Errorf("mining hash computation failed: %w", err))
					return
				}
				localBatch++

				if bytes.Compare(hashBytes[:], targetBytes[:]) <= 0 {
					// 4-Point Submission Gate [F-01, F-02]:
					// 1. Job version matches current active version
					// 2. Chain tip has not changed
					// 3. Timestamp within valid job bounds [MinTimestamp, MaxTimestamp]
					// 4. Target matches expected consensus target
					curVer := atomic.LoadUint64(&activeJobVersion)
					if localJob.JobVersion == curVer {
						bc.Lock.RLock()
						tip := bc.GetLatestBlockUnsafe()
						bc.Lock.RUnlock()
						if tip.Hash == prevBlock.Hash && b.Timestamp >= localJob.MinTimestamp && b.Timestamp <= localJob.MaxTimestamp {
							atomic.AddUint64(&slots[workerID].hashes, uint64(localBatch))
							b.Hash = hex.EncodeToString(hashBytes[:])
							b.Target = localJob.TargetHex
							b.Difficulty = TargetToDifficulty(localJob.ExpectedTarget)
							select {
							case resultChan <- b:
								stopWorkers()
							default:
							}
							return
						}
					}
				}

				b.Nonce++

				if powMode != powjob.ArmaxHashV1 && localBatch&255 == 0 && stopState.stopped.Load() {
					return
				}

				if localBatch >= batchLimit {
					atomic.AddUint64(&slots[workerID].hashes, uint64(localBatch))
					localBatch = 0

					if stopState.stopped.Load() || workerCtx.Err() != nil {
						return
					}

					bc.Lock.RLock()
					tip := bc.GetLatestBlockUnsafe()
					bc.Lock.RUnlock()
					if tip.Hash != prevBlock.Hash {
						recordError(fmt.Errorf("stale block: chain tip updated during mining"))
						return
					}

					curTime := minerNowUnix()
					// Check if current job expired (e.g. crossing TEDR 1,200s boundary or future limit)
					if curTime > localJob.MaxTimestamp {
						var rotErr error
						jobMu.Lock()
						if atomic.LoadUint64(&activeJobVersion) == localJob.JobVersion {
							bc.Lock.RLock()
							nextJob, jErr := buildJobLocked(activeJobVersion+1, curTime)
							bc.Lock.RUnlock()
							if jErr != nil {
								rotErr = jErr
							} else {
								atomic.AddUint64(&activeJobVersion, 1)
								currentJob = nextJob
							}
						}
						localJob = currentJob
						jobMu.Unlock()
						if rotErr != nil {
							recordError(rotErr)
							return
						}

						b.Timestamp = localJob.MinTimestamp
						b.Target = localJob.TargetHex
						b.Difficulty = TargetToDifficulty(localJob.ExpectedTarget)
						targetBytes = localJob.TargetBytes
						hasher, err = powjob.NewHasher(netID, powMode, localJob.PrefixBytes, localJob.SuffixBytes)
						if err != nil {
							recordError(fmt.Errorf("mining hash computation failed: %w", err))
							return
						}
					} else if !IsASERTActive(prevBlock.Index+1) && curTime > b.Timestamp {
						b.Timestamp = curTime
						if err := hasher.UpdatePrefix(powjob.HeaderPrefix(b.Index, b.Timestamp, b.PrevHash, b.MerkleRoot, b.Miner)); err != nil {
							recordError(fmt.Errorf("mining hash computation failed: %w", err))
							return
						}
					}
				}
			}
		}(w)
	}

	var winningBlock Block
	select {
	case err := <-errChan:
		stopWorkers()
		wg.Wait()
		return Block{}, err
	case winningBlock = <-resultChan:
		miningDeterministicRaceHookMu.Lock()
		raceHook := miningDeterministicRaceHook
		miningDeterministicRaceHookMu.Unlock()
		if raceHook != nil {
			raceHook(recordError)
		}
		stopWorkers()
		wg.Wait()
	case <-ctx.Done():
		stopWorkers()
		wg.Wait()
		if firstErr != nil {
			return Block{}, firstErr
		}
		return Block{}, ctx.Err()
	}

	// Check error and cancellation after all workers have stopped and before the block is processed.
	// Do not accept or validate the mined block if the mining round registered an error or was cancelled.
	if firstErr != nil {
		return Block{}, firstErr
	}
	if err := ctx.Err(); err != nil {
		return Block{}, err
	}

	if !bc.ValidateAndAddBlock(winningBlock) {
		bc.Lock.Lock()
		bc.CleanMempoolLocked()
		bc.Lock.Unlock()
		return Block{}, fmt.Errorf("validation failed for newly mined block #%d", winningBlock.Index)
	}
	fmt.Printf("[Mining] Successfully mined block #%d! Nonce: %d, Hash: %s\n", winningBlock.Index, winningBlock.Nonce, winningBlock.Hash)
	return winningBlock, nil
}

// MineBlockWithErr mines a new block synchronously and returns any error encountered [C-13]
func (bc *Blockchain) MineBlockWithErr(minerAddress string) (Block, error) {
	return bc.MineBlockContext(context.Background(), minerAddress)
}

// IsChainValid verifies the cryptographic, consensus, and state integrity of the entire blockchain
func (bc *Blockchain) IsChainValid() bool {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()

	if len(bc.Chain) == 0 {
		return false
	}
	// [C-23] Strictly validate Genesis block against protocol specification for this chain's network
	chainNetID := bc.networkIDLocked()
	if err := ValidateGenesisBlockForNetwork(&bc.Chain[0], chainNetID); err != nil {
		return false
	}

	mat := bc.coinbaseMaturityForNetwork(chainNetID)
	simState := NewStateManager()
	simState.CoinbaseMaturity = mat
	simState.addressNetID = chainNetID
	if err := simState.VerifyAndApplyBlock(&bc.Chain[0], InitialReward, mat); err != nil {
		return false
	}
	runningSupply := InitialReward

	for i := 1; i < len(bc.Chain); i++ {
		currentBlock := bc.Chain[i]
		prevBlock := bc.Chain[i-1]

		if err := validateBlockContext(&currentBlock, &prevBlock, bc.Chain[:i], true); err != nil {
			return false
		}

		reward := CalculateBlockRewardGivenSupply(currentBlock.Index, runningSupply)
		if err := simState.VerifyAndApplyBlock(&currentBlock, reward, mat); err != nil {
			return false
		}
		runningSupply += BlockMintedSubsidy(&currentBlock, reward)
	}
	return true
}

// AdjustDifficulty updates the display difficulty based on current chain tip target
func (bc *Blockchain) AdjustDifficulty() int {
	target := bc.CalculateLWMA1()
	diff := TargetToDifficulty(target)
	bc.Difficulty = diff
	return diff
}
