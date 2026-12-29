package core

import (
	"errors"
	"flag"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/armaxcoincore/armax-coin/core/pqsig"
)

const (
	// Version defines the canonical software and consensus protocol release version [R-10, v1.0.14]
	Version = "1.0.14"

	// MaxReorganizationDepth defines the maximum depth of reorganization allowed (prevents deep 51% history overwrites, 720 blocks = ~1 day at 120s) [D-05]
	MaxReorganizationDepth = 720
)

// ErrLocalStorageFailure marks a local database persistence error during block or fork
// application so callers can distinguish local disk/store faults from invalid peer data.
var ErrLocalStorageFailure = errors.New("local storage persistence failed")

// IsLocalStorageError reports whether err represents a local storage persistence failure.
func IsLocalStorageError(err error) bool {
	return errors.Is(err, ErrLocalStorageFailure)
}

// Checkpoints maintains backward compatibility for legacy callers.
// Deprecated: Use GetCheckpoint or GetNetworkCheckpoints for network-aware checkpoint resolution.
var Checkpoints = map[int]string{
	0: GenesisHash,
}

var checkpointOverrideHook func() map[int]string

// GetCheckpointsForNetwork returns the immutable checkpoint mapping for a specific network ID.
// If an active non-Mainnet test override hook is installed under 'go test', it takes precedence.
func GetCheckpointsForNetwork(netID string) map[int]string {
	canon := strings.ToUpper(strings.TrimSpace(netID))
	if checkpointOverrideHook != nil && !GetActiveNetwork().IsMainnet && canon != "ARMX-MAINNET-1" && canon != "MAINNET" && flag.Lookup("test.v") != nil {
		if override := checkpointOverrideHook(); override != nil {
			return override
		}
	}
	switch canon {
	case "ARMX-MAINNET-1", "MAINNET":
		if len(MainnetProfile.Checkpoints) > 0 {
			return MainnetProfile.Checkpoints
		}
		return map[int]string{0: GenesisHash}
	case "ARMX-TESTNET-1", "TESTNET":
		if len(TestnetProfile.Checkpoints) > 0 {
			return TestnetProfile.Checkpoints
		}
		return map[int]string{0: TestnetGenesisHash}
	case "ARMX-REGTEST-1", "REGTEST":
		if len(RegtestProfile.Checkpoints) > 0 {
			return RegtestProfile.Checkpoints
		}
		return map[int]string{0: GetRegtestGenesisBlock().Hash}
	case "ARMX-SOAK-1", "SOAK":
		if len(SoakProfile.Checkpoints) > 0 {
			return SoakProfile.Checkpoints
		}
		return map[int]string{0: GetSoakGenesisBlock().Hash}
	default:
		prof := GetActiveNetwork()
		if len(prof.Checkpoints) > 0 {
			return prof.Checkpoints
		}
		return map[int]string{0: GetGenesisBlock().Hash}
	}
}

// GetCheckpointForNetwork returns the expected hash for a specific block height and network ID.
func GetCheckpointForNetwork(netID string, height int) (string, bool) {
	ckpts := GetCheckpointsForNetwork(netID)
	hash, exists := ckpts[height]
	return hash, exists && hash != ""
}

// GetNetworkCheckpoints returns the immutable checkpoint mapping for the active network profile.
func GetNetworkCheckpoints() map[int]string {
	return GetCheckpointsForNetwork(GetActiveNetwork().NetworkID)
}

// GetCheckpoint returns the expected hash for a specific block height if a checkpoint is configured.
func GetCheckpoint(height int) (string, bool) {
	return GetCheckpointForNetwork(GetActiveNetwork().NetworkID, height)
}

// resolveChainNetworkID extracts the canonical network ID from the genesis block of a chain history.
// It returns an explicit error if chainHistory is empty or the anchor genesis block is unrecognized,
// preventing silent fallback to the global active profile during consensus validation [C-33].
func resolveChainNetworkID(chainHistory []Block) (string, error) {
	if len(chainHistory) == 0 {
		return "", fmt.Errorf("cannot determine network identity: chain history is empty")
	}
	gen := chainHistory[0]
	if gen.Index != 0 {
		return "", fmt.Errorf("cannot determine network identity: first block in chain history has index %d (expected 0)", gen.Index)
	}
	h := gen.Hash
	t := gen.Target
	if h == GenesisHash {
		return "ARMX-MAINNET-1", nil
	}
	if h == TestnetGenesisHash {
		return "ARMX-TESTNET-1", nil
	}
	if t == RegtestProfile.PowLimitHex || h == GetRegtestGenesisBlock().Hash {
		return "ARMX-REGTEST-1", nil
	}
	if t == SoakProfile.PowLimitHex || h == GetSoakGenesisBlock().Hash {
		return "ARMX-SOAK-1", nil
	}
	return "", fmt.Errorf("cannot determine network identity: unrecognized genesis anchor %s", h)
}

// CalculateChainwork computes the cumulative Proof-of-Work (Chainwork) of a block sequence
// based on Satoshi's 2^256 / (target + 1) work formula.
func CalculateChainwork(chain []Block) *big.Int {
	totalWork := big.NewInt(0)
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)

	for _, b := range chain {
		target := b.GetTarget()
		if target == nil || target.Sign() <= 0 {
			target = DifficultyToTarget(1)
		}
		divisor := new(big.Int).Add(target, big.NewInt(1))
		work := new(big.Int).Div(two256, divisor)
		totalWork.Add(totalWork, work)
	}
	return totalWork
}

// CalculateMedianTimePast computes the median timestamp of up to 11 previous blocks (BIP-113 standard)
func CalculateMedianTimePast(chain []Block, upToIndex int) int64 {
	return CalculateMedianTimePastN(chain, upToIndex, LegacyMTPWindow)
}

// CalculateMedianTimePastN computes the median timestamp of up to window blocks preceding upToIndex.
func CalculateMedianTimePastN(chain []Block, upToIndex int, window int) int64 {
	if upToIndex <= 0 || len(chain) == 0 || window <= 0 {
		return 0
	}
	start := upToIndex - window
	if start < 0 {
		start = 0
	}
	timestamps := make([]int64, 0, upToIndex-start)
	for i := start; i < upToIndex && i < len(chain); i++ {
		timestamps = append(timestamps, chain[i].Timestamp)
	}
	if len(timestamps) == 0 {
		return 0
	}
	sort.Slice(timestamps, func(i, j int) bool {
		return timestamps[i] < timestamps[j]
	})
	return timestamps[len(timestamps)/2]
}

// isStrictCoinbaseConsensusActive reports whether the strict coinbase and Genesis checks apply to
// a chain of network netID: always for Mainnet, otherwise according to that network's profile
// (the active profile when netID is empty, the active network or unknown).
func isStrictCoinbaseConsensusActive(netID string) bool {
	if strings.EqualFold(strings.TrimSpace(netID), MainnetProfile.NetworkID) {
		return true
	}
	return rulesForNetwork(netID).prof.IsMainnet
}

// validateBlockContext performs comprehensive header, contextual, PoW, MTP-11, and size validation
// shared identically between ValidateAndAddBlock and ResolveChain [C-04, C-05, C-06, C-18, T13].
func validateBlockContext(b *Block, prev *Block, chainHistory []Block, isHistorical ...bool) error {
	chainNetID, err := resolveChainNetworkID(chainHistory)
	if err != nil {
		return fmt.Errorf("consensus network context error: %w", err)
	}

	activeNet := GetActiveNetwork()
	var altProf NetworkProfile
	useAltProfile := false
	if chainNetID != activeNet.NetworkID {
		if prof, ok := ProfileForNetworkID(chainNetID); ok {
			altProf = prof
			useAltProfile = true
		}
	}

	if err := rulesForNetwork(chainNetID).checkProtocolSenders(b); err != nil {
		return err
	}

	// 0. Size constraints [C-04]
	var effBlkSize int
	if useAltProfile {
		if altProf.BlockBinarySizeActivationHeight >= 0 && int64(b.Index) >= altProf.BlockBinarySizeActivationHeight {
			if binSz := b.binarySizeForProfile(altProf); binSz > 0 {
				effBlkSize = binSz
			} else {
				effBlkSize = b.Size()
			}
		} else {
			effBlkSize = b.Size()
		}
	} else {
		effBlkSize = EffectiveBlockSize(b)
	}
	if effBlkSize > MaxBlockSize {
		return fmt.Errorf("block size %d exceeds MaxBlockSize (%d)", effBlkSize, MaxBlockSize)
	}
	for idx := range b.Transactions {
		var txSize int
		if useAltProfile {
			altBinary := altProf.BlockBinarySizeActivationHeight >= 0 && int64(b.Index) >= altProf.BlockBinarySizeActivationHeight
			txSize = effectiveTxSizeForProfile(&b.Transactions[idx], altProf, altBinary)
		} else {
			txSize = EffectiveTxSize(&b.Transactions[idx], b.Index)
		}
		if txSize > MaxTxSize {
			return fmt.Errorf("tx #%d size %d exceeds MaxTxSize (%d)", idx, txSize, MaxTxSize)
		}
	}

	// 1. Transaction count constraints
	if len(b.Transactions) == 0 || len(b.Transactions) > MaxBlockTransactions {
		return fmt.Errorf("invalid tx count (%d)", len(b.Transactions))
	}

	// [C-26] Block.Miner must be a valid address of the chain's own network (resolved from its
	// Genesis, not the global profile) and match the coinbase recipient.
	if !ValidateAddressForNetwork(b.Miner, chainNetID) {
		return fmt.Errorf("block #%d invalid miner address '%s'", b.Index, b.Miner)
	}
	coinbaseRecipient := b.Transactions[0].Recipient
	if !MatchAddress(b.Miner, coinbaseRecipient) {
		return fmt.Errorf("block #%d miner mismatch: header miner '%s' does not match coinbase recipient '%s'", b.Index, b.Miner, coinbaseRecipient)
	}
	if isStrictCoinbaseConsensusActive(chainNetID) {
		if cb := b.Transactions[0]; (cb.Type != "" && cb.Type != TxTypeStandard) || (cb.SigAlg != 0 && cb.SigAlg != pqsig.SigAlgMLDSA65) || cb.HashLock != "" || cb.TimeLock != 0 || cb.Preimage != "" {
			return fmt.Errorf("block #%d coinbase must not carry invalid type, sig_alg, or HTLC/extended fields", b.Index)
		}
	}

	// 2. Duplicate transaction and unsupported script field checks within the block [C-18]
	seenTxs := make(map[string]struct{}, len(b.Transactions))
	for idx, tx := range b.Transactions {
		if idx > 0 && ((tx.Type != "" && tx.Type != TxTypeStandard) || tx.HashLock != "" || tx.TimeLock != 0 || tx.Preimage != "") {
			return fmt.Errorf("block #%d tx #%d carries unsupported type or HTLC/extended fields", b.Index, idx)
		}
		h := tx.HashHexForNetwork(chainNetID)
		if _, exists := seenTxs[h]; exists {
			return fmt.Errorf("duplicate transaction %s at index #%d", h, idx)
		}
		seenTxs[h] = struct{}{}
	}

	// 3. Sequential index linkage
	if b.Index != prev.Index+1 {
		return fmt.Errorf("non-sequential index (latest: #%d, got: #%d)", prev.Index, b.Index)
	}

	// 4. Previous hash linkage
	if b.PrevHash != prev.Hash {
		return fmt.Errorf("PrevHash mismatch (got %s, expected %s)", b.PrevHash, prev.Hash)
	}

	// 5. Binary Merkle tree root verification
	calculatedMerkle := CalculateMerkleRootForNetwork(b.Transactions, chainNetID)
	if b.MerkleRoot != calculatedMerkle {
		return fmt.Errorf("merkle root mismatch (got %s, calculated %s)", b.MerkleRoot, calculatedMerkle)
	}

	// 6. Block header hash verification
	var calcHash string
	if useAltProfile {
		calcHash, err = b.CalculateHashWithErrorForProfile(altProf)
	} else {
		calcHash, err = b.CalculateHashWithError()
	}
	if err != nil {
		return fmt.Errorf("block hash computation failed: %w", err)
	}
	if b.Hash == "" || b.Hash != calcHash {
		return fmt.Errorf("calculated hash mismatch")
	}

	// 7. LWMA / ASERT Difficulty and Numerical Target [C-09] (with TEDR anti-stall support)
	var expectedTarget *big.Int
	if useAltProfile {
		expectedTarget = calculateExpectedTargetForProfile(altProf, chainHistory, b.Index, b.Timestamp)
	} else {
		expectedTarget = CalculateExpectedTargetForCandidate(chainHistory, b.Index, b.Timestamp)
	}
	expectedTargetHex := fmt.Sprintf("%064x", expectedTarget)
	if b.Target != expectedTargetHex {
		return fmt.Errorf("target mismatch (got %s, expected %s)", b.Target, expectedTargetHex)
	}
	expectedDifficulty := TargetToDifficulty(expectedTarget)
	if b.Difficulty != expectedDifficulty {
		return fmt.Errorf("difficulty field mismatch (got %d, expected %d)", b.Difficulty, expectedDifficulty)
	}
	if !HashMeetsTarget(b.Hash, expectedTarget) {
		return fmt.Errorf("hash does not meet target")
	}

	// 8. Timestamp sanity checks [C-05, C-06, C-22, T13]:
	// Wall-clock check strictly enforced for real-time tip blocks, bypassed during historical replay
	skipWallClock := len(isHistorical) > 0 && isHistorical[0]
	if !skipWallClock {
		if useAltProfile {
			now := time.Now().Unix()
			limit := int64(LegacyFutureTimestampLimitSeconds)
			if altProf.FutureTimestampLimitActivationHeight >= 0 && b.Index > 0 && int64(b.Index) >= altProf.FutureTimestampLimitActivationHeight {
				limit = FutureTimestampLimitSeconds
			}
			maxFuture := now + limit
			if b.Timestamp > maxFuture {
				return &FutureTimestampError{
					BlockHeight:    b.Index,
					BlockTimestamp: b.Timestamp,
					MaxAllowed:     maxFuture,
					SkewSeconds:    b.Timestamp - maxFuture,
				}
			}
		} else {
			if err := validateFutureTimestamp(b); err != nil {
				return err
			}
		}
	}
	// Median-Time-Past (MTP-11, or MTP-55 plus non-decreasing timestamps from the C1/C2 activation height)
	// strictly verified for ALL blocks [C-05, C-06, C-22, C1, C2]
	if useAltProfile {
		tsActive := altProf.TimestampRulesActivationHeight >= 0 && b.Index > 0 && int64(b.Index) >= altProf.TimestampRulesActivationHeight
		window := LegacyMTPWindow
		if tsActive {
			window = ExtendedMTPWindow
		}
		mtp := CalculateMedianTimePastN(chainHistory, b.Index, window)
		if b.Timestamp <= mtp {
			if window == LegacyMTPWindow {
				return fmt.Errorf("timestamp %d <= MedianTimePast %d", b.Timestamp, mtp)
			}
			return fmt.Errorf("timestamp %d <= MedianTimePast(MTP-%d) %d", b.Timestamp, window, mtp)
		}
		if tsActive && prev != nil && b.Timestamp < prev.Timestamp {
			return fmt.Errorf("timestamp %d is earlier than parent timestamp %d (non-decreasing rule)", b.Timestamp, prev.Timestamp)
		}
	} else {
		if err := validateBlockTimestampRules(b, prev, chainHistory); err != nil {
			return err
		}
	}

	// 9. Checkpoint validation
	if expectedHash, exists := GetCheckpointForNetwork(chainNetID, b.Index); exists {
		if b.Hash != expectedHash {
			return fmt.Errorf("checkpoint mismatch for block #%d on %s: expected %s, got %s", b.Index, chainNetID, expectedHash, b.Hash)
		}
	}

	return nil
}

// ValidateBlock validates a candidate against a disposable state copy.
// It must not modify the active blockchain state.
func (bc *Blockchain) ValidateBlock(newBlock Block) error {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()

	if bc.State == nil {
		return fmt.Errorf("blockchain state is not initialized")
	}

	candidateState := bc.State.Clone()
	return bc.validateBlockAgainstStateLocked(newBlock, candidateState)
}

// ValidateBlockLocked validates and applies a block to the supplied active
// state. The caller must hold bc.Lock for writing.
func (bc *Blockchain) ValidateBlockLocked(newBlock Block) error {
	return bc.validateBlockAgainstStateLocked(newBlock, bc.State)
}

// validateBlockAgainstStateLocked validates the block and applies its
// transactions only to the state passed to this helper.
func (bc *Blockchain) validateBlockAgainstStateLocked(
	newBlock Block,
	state *StateManager,
) error {
	if state == nil {
		return fmt.Errorf("blockchain state is not initialized")
	}

	latestBlock := bc.GetLatestBlockUnsafe()

	if err := validateBlockContext(
		&newBlock,
		&latestBlock,
		bc.Chain,
	); err != nil {
		return err
	}

	supply := bc.cachedSupply
	if supply <= 0 && len(bc.Chain) > 0 {
		supply = CalculateCirculatingSupply(bc.Chain)
	}
	blockReward := CalculateBlockRewardGivenSupply(newBlock.Index, supply)

	if err := state.VerifyAndApplyBlock(
		&newBlock,
		blockReward,
		bc.GetCoinbaseMaturity(),
	); err != nil {
		return fmt.Errorf("state validation failed: %w", err)
	}

	return nil
}

// PreCheckBlock performs inexpensive stateless and tip-contextual validation on an incoming block
// WITHOUT acquiring the global write lock and WITHOUT cloning the ledger state [T2].
// It returns an error if the block violates structural constraints, Merkle tree root, header hash,
// PoW target difficulty, timestamp sanity, or linkage to the current tip.
func (bc *Blockchain) PreCheckBlock(b *Block) error {
	return bc.PreCheckBlockWithHash(b, "")
}

// PreCheckBlockWithHash is PreCheckBlock for a caller that has already computed b's header hash
// with CalculateHashWithError, so the header is not hashed again. calcHash must be that result and
// never a value taken from a peer; an empty calcHash is computed here. Full validation of an
// accepted block still recomputes the hash itself.
func (bc *Blockchain) PreCheckBlockWithHash(b *Block, calcHash string) error {
	if b == nil {
		return fmt.Errorf("block is nil")
	}

	calcHash, err := bc.PreCheckBlockStructureWithHash(b, calcHash)
	if err != nil {
		return err
	}

	// 6. Chain tip linkage and expected target under RLock (no write lock, no state clone)
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()

	latest := bc.GetLatestBlockUnsafe()
	if b.Index != latest.Index+1 {
		return fmt.Errorf("non-sequential index (latest: #%d, got: #%d)", latest.Index, b.Index)
	}
	if b.PrevHash != latest.Hash {
		return fmt.Errorf("PrevHash mismatch (got %s, expected %s)", b.PrevHash, latest.Hash)
	}

	expectedTarget := CalculateExpectedTargetForCandidate(bc.Chain, b.Index, b.Timestamp)
	expectedTargetHex := fmt.Sprintf("%064x", expectedTarget)
	if b.Target != expectedTargetHex {
		return fmt.Errorf("target mismatch (got %s, expected %s)", b.Target, expectedTargetHex)
	}
	expectedDifficulty := TargetToDifficulty(expectedTarget)
	if b.Difficulty != expectedDifficulty {
		return fmt.Errorf("difficulty field mismatch (got %d, expected %d)", b.Difficulty, expectedDifficulty)
	}
	if !HashMeetsTarget(calcHash, expectedTarget) {
		return fmt.Errorf("hash does not meet expected target")
	}

	// 7. Timestamp sanity checks [C-05, C-06, C-22]
	if err := validateFutureTimestamp(b); err != nil {
		return err
	}
	if err := validateBlockTimestampRules(b, &latest, bc.Chain); err != nil {
		return err
	}

	return nil
}

// PreCheckBlockStructure runs the checks of PreCheckBlock that need no chain context: coinbase keys
// and SYSTEM senders, size and transaction count limits, miner address and coinbase recipient,
// unsupported transaction fields, duplicate transactions, the Merkle root, and the header hash. It
// returns the recomputed header hash. It lets a node screen blocks it cannot link to its tip yet,
// such as orphans and competing fork blocks, with the same rules PreCheckBlock applies to tip
// successors.
func (bc *Blockchain) PreCheckBlockStructure(b *Block) (string, error) {
	return bc.PreCheckBlockStructureWithHash(b, "")
}

// PreCheckBlockStructureWithHash is PreCheckBlockStructure with an already computed header hash,
// under the same terms as PreCheckBlockWithHash.
func (bc *Blockchain) PreCheckBlockStructureWithHash(b *Block, calcHash string) (string, error) {
	if b == nil {
		return "", fmt.Errorf("block is nil")
	}
	chainNetID := bc.GetNetworkID()
	if err := rulesForNetwork(chainNetID).checkProtocolSenders(b); err != nil {
		return "", err
	}

	// 0. Size constraints [C-04]
	if effBlkSize := EffectiveBlockSize(b); effBlkSize > MaxBlockSize {
		return "", fmt.Errorf("block size %d exceeds MaxBlockSize (%d)", effBlkSize, MaxBlockSize)
	}
	for idx := range b.Transactions {
		if txSize := EffectiveTxSize(&b.Transactions[idx], b.Index); txSize > MaxTxSize {
			return "", fmt.Errorf("tx #%d size %d exceeds MaxTxSize (%d)", idx, txSize, MaxTxSize)
		}
	}

	// 1. Transaction count constraints
	if len(b.Transactions) == 0 || len(b.Transactions) > MaxBlockTransactions {
		return "", fmt.Errorf("invalid tx count (%d)", len(b.Transactions))
	}

	// 2. Miner address and coinbase recipient match [C-26]
	if !ValidateAddress(b.Miner) {
		return "", fmt.Errorf("block #%d invalid miner address '%s'", b.Index, b.Miner)
	}
	coinbaseRecipient := b.Transactions[0].Recipient
	if !MatchAddress(b.Miner, coinbaseRecipient) {
		return "", fmt.Errorf("block #%d miner mismatch: header miner '%s' does not match coinbase recipient '%s'", b.Index, b.Miner, coinbaseRecipient)
	}
	if isStrictCoinbaseConsensusActive(chainNetID) {
		if cb := b.Transactions[0]; (cb.Type != "" && cb.Type != TxTypeStandard) || (cb.SigAlg != 0 && cb.SigAlg != pqsig.SigAlgMLDSA65) || cb.HashLock != "" || cb.TimeLock != 0 || cb.Preimage != "" {
			return "", fmt.Errorf("block #%d coinbase must not carry invalid type, sig_alg, or HTLC/extended fields", b.Index)
		}
	}

	// 3. Duplicate transactions and unsupported script field checks within the block [C-18]
	seenTxs := make(map[string]struct{}, len(b.Transactions))
	for idx, tx := range b.Transactions {
		if idx > 0 && ((tx.Type != "" && tx.Type != TxTypeStandard) || tx.HashLock != "" || tx.TimeLock != 0 || tx.Preimage != "") {
			return "", fmt.Errorf("block #%d tx #%d carries unsupported type or HTLC/extended fields", b.Index, idx)
		}
		h := tx.HashHexForNetwork(chainNetID)
		if _, exists := seenTxs[h]; exists {
			return "", fmt.Errorf("duplicate transaction %s at index #%d", h, idx)
		}
		seenTxs[h] = struct{}{}
	}

	// 4. Binary Merkle tree root verification
	calculatedMerkle := CalculateMerkleRootForNetwork(b.Transactions, chainNetID)
	if b.MerkleRoot != calculatedMerkle {
		return "", fmt.Errorf("merkle root mismatch (got %s, calculated %s)", b.MerkleRoot, calculatedMerkle)
	}

	// 5. Header hash calculation verification
	if calcHash == "" {
		var err error
		if calcHash, err = b.CalculateHashWithError(); err != nil {
			return "", fmt.Errorf("block hash computation failed: %w", err)
		}
	}
	if b.Hash == "" || b.Hash != calcHash {
		return "", fmt.Errorf("calculated hash mismatch")
	}

	return calcHash, nil
}

// ValidateAndAddBlock validates an incoming block from the P2P network and appends it if valid
func (bc *Blockchain) ValidateAndAddBlock(newBlock Block) bool {
	ok, _ := bc.ValidateAndAddBlockWithError(newBlock)
	return ok
}

// ValidateAndAddBlockWithError validates an incoming block from the P2P network,
// appends it to the active chain if valid, and returns the specific validation or persistence
// error if rejected.
func (bc *Blockchain) ValidateAndAddBlockWithError(newBlock Block) (bool, error) {
	bc.Lock.Lock()
	defer bc.Lock.Unlock()

	// Capture undo record of accounts before block application [C-24, C-25]
	undo := &BlockUndoRecord{
		Height:   newBlock.Index,
		PrevAccs: make(map[string]AccountState),
	}
	if len(newBlock.Transactions) > 0 && bc.State != nil {
		minerHex, err := AddressToHex(newBlock.Transactions[0].Recipient)
		if err == nil {
			if acc, ok := bc.State.Accounts[minerHex]; ok {
				undo.PrevAccs[minerHex] = cloneAccountState(acc)
			} else {
				undo.PrevAccs[minerHex] = AccountState{Balance: 0, Nonce: 0}
			}
		}
		for _, tx := range newBlock.Transactions[1:] {
			sHex, err := AddressToHex(tx.Sender)
			if err == nil {
				if _, exists := undo.PrevAccs[sHex]; !exists {
					if acc, ok := bc.State.Accounts[sHex]; ok {
						undo.PrevAccs[sHex] = cloneAccountState(acc)
					} else {
						undo.PrevAccs[sHex] = AccountState{Balance: 0, Nonce: 0}
					}
				}
			}
			rHex, err := AddressToHex(tx.Recipient)
			if err == nil {
				if _, exists := undo.PrevAccs[rHex]; !exists {
					if acc, ok := bc.State.Accounts[rHex]; ok {
						undo.PrevAccs[rHex] = cloneAccountState(acc)
					} else {
						undo.PrevAccs[rHex] = AccountState{Balance: 0, Nonce: 0}
					}
				}
			}
		}
	}

	// Snapshot state before validation because validation applies transactions
	// to the active state.
	oldState := bc.State.Clone()

	oldChainLen := len(bc.Chain)
	oldDifficulty := bc.Difficulty
	oldBlockReward := bc.BlockReward
	oldCachedSupply := bc.cachedSupply
	oldCachedTotalTx := bc.cachedTotalTx

	var oldCachedWork *big.Int
	if bc.cachedWork != nil {
		oldCachedWork = new(big.Int).Set(bc.cachedWork)
	}

	if err := bc.ValidateBlockLocked(newBlock); err != nil {
		// Validation may have partially changed state; restore it.
		bc.State = oldState
		bc.Chain = bc.Chain[:oldChainLen]
		bc.Difficulty = oldDifficulty
		bc.BlockReward = oldBlockReward
		bc.setCachedSupply(oldCachedSupply)
		bc.cachedTotalTx = oldCachedTotalTx
		bc.cachedWork = oldCachedWork

		fmt.Printf(
			"[Consensus] [!] Rejected block #%d: %v\n",
			newBlock.Index,
			err,
		)
		return false, err
	}

	// Block is 100% valid! Append to chain

	if bc.cachedSupply <= 0 && oldChainLen > 0 {
		bc.setCachedSupply(CalculateCirculatingSupply(bc.Chain))
	}
	blockReward := bc.GetBlockReward(newBlock.Index)
	bc.Chain = append(bc.Chain, newBlock)
	bc.AdjustDifficulty()
	minted := BlockMintedSubsidy(&newBlock, blockReward)
	newSupply := bc.cachedSupply + minted
	if newSupply > MaxSupply {
		newSupply = MaxSupply
	}
	bc.setCachedSupply(newSupply)
	bc.BlockReward = bc.GetBlockReward(newBlock.Index + 1)
	bc.cachedTotalTx += int64(len(newBlock.Transactions))

	// Incrementally update cachedWork
	if bc.cachedWork != nil {
		target := newBlock.GetTarget()
		if target == nil || target.Sign() <= 0 {
			target = DifficultyToTarget(1)
		}
		div := new(big.Int).Add(target, big.NewInt(1))
		bw := new(big.Int).Div(Two256, div)
		bc.cachedWork = new(big.Int).Add(bc.cachedWork, bw)
	} else {
		bc.cachedWork = CalculateChainwork(bc.Chain)
	}

	// Persist the block before cleaning the mempool or reporting success.
	// SaveBlockToStore must persist cachedWork without incrementing it again.
	if !bc.isStoreFailed() && bc.StoragePath != "IN_MEMORY" && bc.StoragePath != ":memory:" {
		if err := bc.SaveBlockToStore(&newBlock, undo); err != nil {
			bc.State = oldState
			bc.Chain = bc.Chain[:oldChainLen]
			bc.Difficulty = oldDifficulty
			bc.BlockReward = oldBlockReward
			bc.setCachedSupply(oldCachedSupply)
			bc.cachedTotalTx = oldCachedTotalTx
			bc.cachedWork = oldCachedWork

			fmt.Printf(
				"[Consensus] failed to persist block #%d; state rolled back: %v\n",
				newBlock.Index,
				err,
			)
			return false, fmt.Errorf("%w: %w", ErrLocalStorageFailure, err)
		}
	} else {
		bc.undoLock.Lock()
		if bc.undoHistory == nil {
			bc.undoHistory = make(map[int]*BlockUndoRecord)
		}
		bc.undoHistory[newBlock.Index] = undo
		if newBlock.Index > UndoRecordRetention {
			delete(bc.undoHistory, newBlock.Index-UndoRecordRetention)
		}
		bc.undoLock.Unlock()
	}

	// Only clean the mempool after persistence succeeds.
	if len(bc.Mempool) > 0 {
		var remainingMempool []Transaction

		for _, mTx := range bc.Mempool {
			isConfirmed := false
			mHash := mTx.HashHex()

			for _, bTx := range newBlock.Transactions {
				if bTx.HashHex() == mHash {
					isConfirmed = true
					break
				}
			}
			if !isConfirmed {
				remainingMempool = append(remainingMempool, mTx)
			}
		}
		bc.Mempool = remainingMempool
		bc.CleanMempoolLocked()
	}

	return true, nil
}

// ResolveChain resolves blockchain forks using the Satoshi Cumulative Proof-of-Work (Chainwork) rule,
// resolveForkRollbackStepHook, when non-nil, runs after each undo record is applied during the
// ResolveFork state rollback. Only in-package tests set it, to exercise overlapping reorganizations.
var resolveForkRollbackStepHook func(height int)

// ResolveFork reorganizes the local blockchain to a candidate fork branch starting at ancestorIndex [C-24].
// It validates ONLY the candidate blocks in newBlocks, rolls back the state using undo records,
// enforces the Satoshi cumulative chainwork rule, bounded reorg depth (<= 720), and atomic state updates.
// Every candidate header is validated before the state is copied or rolled back.
//
// Reorganizations are serialized by reorgMu: the undo rollback runs outside bc.Lock, and a second
// reorganization committing in the middle of it would replace undo records the first one has not
// read yet, mixing records from two branches into the rolled-back state.
func (bc *Blockchain) ResolveFork(ancestorIndex int, newBlocks []Block) error {
	bc.reorgMu.Lock()
	defer bc.reorgMu.Unlock()

	bc.Lock.RLock()
	localLen := len(bc.Chain)
	if ancestorIndex < 0 || ancestorIndex >= localLen {
		bc.Lock.RUnlock()
		return fmt.Errorf("invalid ancestor index: %d (local chain length: %d)", ancestorIndex, localLen)
	}

	// [C-24] Reorganization depth check
	reorgDepth := (localLen - 1) - ancestorIndex
	if reorgDepth > MaxReorganizationDepth {
		bc.Lock.RUnlock()
		return fmt.Errorf("fork depth %d exceeds maximum allowed reorg depth of %d blocks", reorgDepth, MaxReorganizationDepth)
	}

	if len(newBlocks) == 0 {
		bc.Lock.RUnlock()
		return fmt.Errorf("candidate block segment is empty")
	}

	// Verify linkage of newBlocks to ancestor
	ancestor := bc.Chain[ancestorIndex]
	if newBlocks[0].Index != ancestor.Index+1 {
		bc.Lock.RUnlock()
		return fmt.Errorf("first candidate block index #%d does not match expected #%d", newBlocks[0].Index, ancestor.Index+1)
	}
	if newBlocks[0].PrevHash != ancestor.Hash {
		bc.Lock.RUnlock()
		return fmt.Errorf("first candidate block #%d PrevHash mismatch (got %s, expected %s)", newBlocks[0].Index, newBlocks[0].PrevHash, ancestor.Hash)
	}
	for i := 1; i < len(newBlocks); i++ {
		if newBlocks[i].Index != newBlocks[i-1].Index+1 {
			bc.Lock.RUnlock()
			return fmt.Errorf("candidate blocks are not contiguous: block #%d follows #%d", newBlocks[i].Index, newBlocks[i-1].Index)
		}
		if newBlocks[i].PrevHash != newBlocks[i-1].Hash {
			bc.Lock.RUnlock()
			return fmt.Errorf("candidate block #%d PrevHash mismatch", newBlocks[i].Index)
		}
	}

	// Calculate cumulative chainwork
	localWork := CalculateChainwork(bc.Chain)
	candidateWork := CalculateChainwork(bc.Chain[:ancestorIndex+1])
	for _, b := range newBlocks {
		target := b.GetTarget()
		if target == nil || target.Sign() <= 0 {
			target = DifficultyToTarget(1)
		}
		div := new(big.Int).Add(target, big.NewInt(1))
		bw := new(big.Int).Div(Two256, div)
		candidateWork = new(big.Int).Add(candidateWork, bw)
	}

	if candidateWork.Cmp(localWork) <= 0 {
		bc.Lock.RUnlock()
		return fmt.Errorf("candidate chainwork is not strictly greater than active chainwork")
	}

	// The chainwork above only adds up the targets the candidate blocks claim. Check every candidate
	// header against its proof of work and the difficulty schedule before copying the state, rolling
	// it back, or replaying the chain. The first block is checked against the active chain in place,
	// so not even the chain slice is copied for a branch that fails there.
	if err := validateBlockContext(&newBlocks[0], &ancestor, bc.Chain[:ancestorIndex+1]); err != nil {
		bc.Lock.RUnlock()
		return fmt.Errorf("candidate block #%d validation failed: %w", newBlocks[0].Index, err)
	}
	prefixChain := append([]Block(nil), bc.Chain[:ancestorIndex+1]...)
	bc.Lock.RUnlock()

	simulatedChain := append(prefixChain, newBlocks...)
	for i := 1; i < len(newBlocks); i++ {
		idxInSim := ancestorIndex + 1 + i
		if err := validateBlockContext(&newBlocks[i], &simulatedChain[idxInSim-1], simulatedChain[:idxInSim]); err != nil {
			return fmt.Errorf("candidate block #%d validation failed: %w", newBlocks[i].Index, err)
		}
	}

	// Snapshot state for tentative rollback and candidate execution. bc.Lock was released during the
	// header checks, so the local tip may have grown: the state must be rolled back from the tip it
	// belongs to, not from the one seen at the start. Only reorganizations replace existing blocks,
	// and reorgMu excludes those, but the ancestor is checked again rather than assumed.
	bc.Lock.RLock()
	localLen = len(bc.Chain)
	if ancestorIndex >= localLen || bc.Chain[ancestorIndex].Hash != ancestor.Hash {
		bc.Lock.RUnlock()
		return fmt.Errorf("local chain reorganized concurrently during fork resolution")
	}
	var clonedState *StateManager
	if bc.State != nil {
		clonedState = bc.State.Clone()
	} else {
		clonedState = NewStateManager()
	}
	bc.Lock.RUnlock()

	chainNetID := bc.GetNetworkID()
	chainMat := bc.coinbaseMaturityForNetwork(chainNetID)
	if clonedState.addressNetID == "" {
		clonedState.addressNetID = chainNetID
	}

	// Rollback state from localLen-1 down to ancestorIndex+1 using undo records [C-24]
	for h := localLen - 1; h > ancestorIndex; h-- {
		undo, err := bc.GetBlockUndoRecord(h)
		if err == nil && undo != nil {
			for hexAddr, prevAcc := range undo.PrevAccs {
				if prevAcc.Balance == 0 && prevAcc.Nonce == 0 && len(prevAcc.Immature) == 0 {
					delete(clonedState.Accounts, hexAddr)
				} else {
					clonedState.Accounts[hexAddr] = cloneAccountState(prevAcc)
				}
			}
			if resolveForkRollbackStepHook != nil {
				resolveForkRollbackStepHook(h)
			}
		} else {
			// Fallback: Rebuild state up to ancestorIndex if undo records unavailable
			clonedState = NewStateManager()
			clonedState.CoinbaseMaturity = chainMat
			clonedState.addressNetID = chainNetID
			var fallbackSupply int64 = 0
			for i := 0; i <= ancestorIndex; i++ {
				r := CalculateBlockRewardGivenSupply(i, fallbackSupply)
				if err := clonedState.VerifyAndApplyBlock(&prefixChain[i], r, chainMat); err != nil {
					return fmt.Errorf("failed to reconstruct state at ancestor: %w", err)
				}
				fallbackSupply += BlockMintedSubsidy(&prefixChain[i], r)
			}
			break
		}
	}

	// Compute running supply at ancestorIndex
	var runningSupply int64 = 0
	for i := 0; i <= ancestorIndex; i++ {
		r := CalculateBlockRewardGivenSupply(i, runningSupply)
		runningSupply += BlockMintedSubsidy(&prefixChain[i], r)
	}

	// Execute candidate newBlocks sequentially against clonedState while recording undo entries.
	// Their headers, linkage and structure were validated above.
	newUndos := make(map[int]*BlockUndoRecord, len(newBlocks))

	for i := 0; i < len(newBlocks); i++ {
		curr := &newBlocks[i]

		undo := &BlockUndoRecord{
			Height:   curr.Index,
			PrevAccs: make(map[string]AccountState),
		}
		if len(curr.Transactions) > 0 {
			if minerHex, err := clonedState.addressHex(curr.Transactions[0].Recipient); err == nil {
				if acc, ok := clonedState.Accounts[minerHex]; ok {
					undo.PrevAccs[minerHex] = cloneAccountState(acc)
				} else {
					undo.PrevAccs[minerHex] = AccountState{}
				}
			}
			for _, tx := range curr.Transactions[1:] {
				if sHex, err := clonedState.addressHex(tx.Sender); err == nil {
					if _, exists := undo.PrevAccs[sHex]; !exists {
						if acc, ok := clonedState.Accounts[sHex]; ok {
							undo.PrevAccs[sHex] = cloneAccountState(acc)
						} else {
							undo.PrevAccs[sHex] = AccountState{}
						}
					}
				}
				if rHex, err := clonedState.addressHex(tx.Recipient); err == nil {
					if _, exists := undo.PrevAccs[rHex]; !exists {
						if acc, ok := clonedState.Accounts[rHex]; ok {
							undo.PrevAccs[rHex] = cloneAccountState(acc)
						} else {
							undo.PrevAccs[rHex] = AccountState{}
						}
					}
				}
			}
		}

		reward := CalculateBlockRewardGivenSupply(curr.Index, runningSupply)
		if err := clonedState.VerifyAndApplyBlock(curr, reward, chainMat); err != nil {
			return fmt.Errorf("candidate block #%d state execution failed: %w", curr.Index, err)
		}
		newUndos[curr.Index] = undo
		runningSupply += BlockMintedSubsidy(curr, reward)
	}

	// Step 4: Acquire write lock for the atomic switch
	bc.Lock.Lock()
	defer bc.Lock.Unlock()

	// Re-verify that local chainwork hasn't surpassed candidate chainwork while validating
	if candidateWork.Cmp(CalculateChainwork(bc.Chain)) <= 0 {
		return fmt.Errorf("candidate chainwork is no longer greater than active chainwork")
	}

	// Re-verify reorg depth against current chain under write lock
	currentLocalLen := len(bc.Chain)
	if ancestorIndex >= currentLocalLen || bc.Chain[ancestorIndex].Hash != ancestor.Hash {
		return fmt.Errorf("local chain reorganized concurrently during fork resolution")
	}
	currentReorgDepth := (currentLocalLen - 1) - ancestorIndex
	if currentReorgDepth > MaxReorganizationDepth {
		return fmt.Errorf("fork depth %d exceeds maximum allowed reorg depth of %d blocks", currentReorgDepth, MaxReorganizationDepth)
	}

	// Collect orphaned transactions from overridden local blocks
	var orphanedTxs []Transaction
	for i := ancestorIndex + 1; i < currentLocalLen; i++ {
		for _, tx := range bc.Chain[i].Transactions {
			if !strings.EqualFold(tx.Sender, "SYSTEM") {
				orphanedTxs = append(orphanedTxs, tx)
			}
		}
	}

	// Reschedule valid unconfirmed transactions back into mempool
	candidateTxMap := make(map[string]struct{})
	for _, b := range newBlocks {
		for _, tx := range b.Transactions {
			candidateTxMap[tx.HashHex()] = struct{}{}
		}
	}

	// Snapshot current in-memory state before mutating so we can roll back cleanly if disk persistence fails
	prevChain := bc.Chain
	prevState := bc.State
	prevSupply := bc.cachedSupply
	prevWork := bc.cachedWork
	prevTotalTx := bc.cachedTotalTx
	prevDifficulty := bc.Difficulty
	prevReward := bc.BlockReward
	prevMempool := append([]Transaction(nil), bc.Mempool...)
	bc.undoLock.Lock()
	prevUndos := make(map[int]*BlockUndoRecord, len(bc.undoHistory))
	for k, v := range bc.undoHistory {
		prevUndos[k] = v
	}
	bc.undoLock.Unlock()

	// Re-inject valid unconfirmed orphaned txs BEFORE existing mempool entries so lower nonces
	// from rolled-back blocks are evaluated before higher pending nonces already in mempool.
	// Defer MaxMempoolSize capping until after CleanMempoolLocked() so state-invalid orphans cannot
	// crowd out valid pending transactions.
	requeued := make([]Transaction, 0, len(orphanedTxs)+len(bc.Mempool))
	seenRequeue := make(map[string]struct{}, len(orphanedTxs)+len(bc.Mempool))
	for _, oTx := range orphanedTxs {
		oHash := oTx.HashHex()
		if _, confirmed := candidateTxMap[oHash]; confirmed {
			continue
		}
		if _, seen := seenRequeue[oHash]; seen {
			continue
		}
		// [F6-PERF] Cryptographic signature verification for orphaned transactions re-entering mempool
		if oTx.Verify() {
			requeued = append(requeued, oTx)
			seenRequeue[oHash] = struct{}{}
		}
	}
	for _, mTx := range bc.Mempool {
		mHash := mTx.HashHex()
		if _, confirmed := candidateTxMap[mHash]; confirmed {
			continue
		}
		if _, seen := seenRequeue[mHash]; seen {
			continue
		}
		requeued = append(requeued, mTx)
		seenRequeue[mHash] = struct{}{}
	}
	bc.Mempool = requeued

	// Replace active chain and state atomically using a fresh slice backing array
	nextChain := append([]Block(nil), bc.Chain[:ancestorIndex+1]...)
	nextChain = append(nextChain, newBlocks...)
	bc.Chain = nextChain
	bc.State = clonedState
	bc.setCachedSupply(runningSupply)
	bc.cachedWork = candidateWork
	bc.undoLock.Lock()
	if bc.undoHistory == nil {
		bc.undoHistory = make(map[int]*BlockUndoRecord)
	}
	for h := ancestorIndex + 1; h < currentLocalLen; h++ {
		delete(bc.undoHistory, h)
	}
	for h, u := range newUndos {
		bc.undoHistory[h] = u
		if h > UndoRecordRetention {
			delete(bc.undoHistory, h-UndoRecordRetention)
		}
	}
	bc.undoLock.Unlock()
	var reorgTotalTx int64 = 0
	for _, b := range bc.Chain {
		reorgTotalTx += int64(len(b.Transactions))
	}
	bc.cachedTotalTx = reorgTotalTx
	bc.AdjustDifficulty()
	bc.BlockReward = CalculateBlockRewardGivenSupply(len(bc.Chain), runningSupply)

	bc.CleanMempoolLocked()
	if len(bc.Mempool) > MaxMempoolSize {
		bc.Mempool = bc.Mempool[:MaxMempoolSize]
		bc.CleanMempoolLocked()
	}
	if !bc.isStoreFailed() && bc.StoragePath != "IN_MEMORY" && (bc.hasOpenStoreDB() || bc.StoragePath != "") {
		if err := bc.saveToFileFrom(ancestorIndex + 1); err != nil {
			bc.Chain = prevChain
			bc.State = prevState
			bc.setCachedSupply(prevSupply)
			bc.cachedWork = prevWork
			bc.cachedTotalTx = prevTotalTx
			bc.Difficulty = prevDifficulty
			bc.BlockReward = prevReward
			bc.Mempool = prevMempool
			bc.undoLock.Lock()
			bc.undoHistory = prevUndos
			bc.undoLock.Unlock()
			return fmt.Errorf("%w: failed to persist blockchain state to disk after reorg: %w", ErrLocalStorageFailure, err)
		}
	}

	topHeight := len(bc.Chain) - 1
	totalBlocks := len(bc.Chain)
	latest := bc.Chain[topHeight]
	hashPrefix := latest.Hash
	if len(hashPrefix) > 16 {
		hashPrefix = hashPrefix[:16] + "..."
	}
	if ancestorIndex < currentLocalLen-1 {
		LogInfo(LogCategoryValidation, "Successfully reorganized chain at ancestor #%d! New height: #%d (%d blocks, tip: %s)", ancestorIndex, topHeight, totalBlocks, hashPrefix)
	} else {
		LogInfo(LogCategoryValidation, "Successfully synchronized %d blocks from ancestor #%d! New height: #%d (%d blocks, tip: %s)", len(newBlocks), ancestorIndex, topHeight, totalBlocks, hashPrefix)
	}
	return nil
}

// ResolveChain resolves blockchain forks using the Satoshi Cumulative Proof-of-Work (Chainwork) rule.
// It locates the common ancestor fork point and delegates to ResolveFork [C-24].
func (bc *Blockchain) ResolveChain(candidateChain []Block) bool {
	if len(candidateChain) == 0 {
		return false
	}

	// [C-23] Never trust peer block 0; validate strictly against Genesis specification
	if err := ValidateGenesisBlock(&candidateChain[0]); err != nil {
		fmt.Printf("[Consensus] Candidate chain rejected: invalid genesis block 0: %v\n", err)
		return false
	}
	candidateChain[0] = GetGenesisBlock()

	bc.Lock.RLock()
	localLen := len(bc.Chain)
	minLen := localLen
	if len(candidateChain) < minLen {
		minLen = len(candidateChain)
	}
	forkPoint := -1
	for i := 0; i < minLen; i++ {
		if bc.Chain[i].Hash == candidateChain[i].Hash {
			forkPoint = i
		} else {
			break
		}
	}
	bc.Lock.RUnlock()

	if forkPoint == -1 || forkPoint >= len(candidateChain)-1 {
		return false
	}

	err := bc.ResolveFork(forkPoint, candidateChain[forkPoint+1:])
	if err != nil {
		fmt.Printf("[Consensus] ResolveFork failed: %v\n", err)
		return false
	}
	return true
}

// GetTotalChainworkUnsafe returns the cumulative Proof-of-Work assuming bc.Lock is already held
func (bc *Blockchain) GetTotalChainworkUnsafe() *big.Int {
	if bc.cachedWork != nil {
		return new(big.Int).Set(bc.cachedWork)
	}
	return CalculateChainwork(bc.Chain)
}

// GetTotalChainwork returns the cumulative Proof-of-Work of the active blockchain in O(1) [C-24, N-14]
func (bc *Blockchain) GetTotalChainwork() *big.Int {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return bc.GetTotalChainworkUnsafe()
}

// InvalidateChainworkCache resets the chainwork cache when a reorganization occurs
func (bc *Blockchain) InvalidateChainworkCache() {
	bc.cachedWork = nil
}
