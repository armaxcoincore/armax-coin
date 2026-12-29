//go:build testhooks

package core

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core/pqsig"
)

func mustParseTargetHex(t *testing.T, hexStr string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(hexStr, 16)
	if !ok {
		t.Fatalf("invalid target hex %q", hexStr)
	}
	return v
}

func makeProfileKeyAccount(t *testing.T, netID string) (*pqsig.PrivateKey, string, string) {
	t.Helper()
	priv, _, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub := priv.PublicKeyBytes()
	addr, err := PubToAddressForNetwork(pqsig.SigAlgMLDSA65, pub, netID)
	if err != nil {
		t.Fatalf("PubToAddressForNetwork(%s): %v", netID, err)
	}
	return priv, hex.EncodeToString(pub), addr
}

func signTxForProfile(t *testing.T, tx *Transaction, priv *pqsig.PrivateKey, netID string) {
	t.Helper()
	tx.SigAlg = pqsig.SigAlgMLDSA65
	tx.SenderPub = hex.EncodeToString(priv.PublicKeyBytes())
	sig, err := priv.Sign(tx.HashForNetwork(netID))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	tx.Signature = hex.EncodeToString(sig)
	tx.InvalidateCache()
}

// TestMainnet_RejectsAllRuntimeOverrides verifies that runtime activation and policy overrides
// never alter Mainnet consensus behavior and that active-network overrides never leak into
// cross-profile rule evaluation.
func TestMainnet_RejectsAllRuntimeOverrides(t *testing.T) {
	LockNetworkForTesting(t)
	SetNetworkForTesting(true)
	SetAllowMainnetForTesting(true)
	EnableLocalMainnet()
	t.Cleanup(func() {
		DisableLocalMainnet()
		SetAllowMainnetForTesting(false)
		ResetArmaxHashActivationHeightOverride()
		ResetArmaxHashV2ActivationHeightOverride()
		ResetAntiStallActivationHeightOverride()
		ResetASERTActivationHeightOverride()
		ResetBlockBinarySizeActivationHeightOverride()
		ResetMempoolBinaryFeeActivationHeightOverride()
		ResetFutureTimestampLimitActivationHeightOverride()
		ResetTimestampRulesActivationHeightOverride()
		ResetTreasuryOverrides()
		ResetMultisigActivationHeightOverride()
	})

	if err := SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}

	SetArmaxHashActivationHeight(99999)
	SetArmaxHashV2ActivationHeight(99999)
	SetAntiStallActivationHeight(1)
	SetASERTActivationHeight(99999)
	SetBlockBinarySizeActivationHeight(99999)
	SetMempoolBinaryFeeActivationHeight(99999)
	SetFutureTimestampLimitActivationHeight(99999)
	SetTimestampRulesActivationHeight(99999)
	SetTreasurySplitEndHeight(5)
	SetTreasuryAddress("ax1overriddenaddress")
	SetMultisigActivationHeight(99999)

	if got := GetArmaxHashActivationHeight(); got != MainnetProfile.ArmaxHashActivationHeight {
		t.Errorf("GetArmaxHashActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.ArmaxHashActivationHeight)
	}
	if got := GetArmaxHashV2ActivationHeight(); got != MainnetProfile.ArmaxHashV2ActivationHeight {
		t.Errorf("GetArmaxHashV2ActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.ArmaxHashV2ActivationHeight)
	}
	if !IsArmaxHashV2Active(1) {
		t.Errorf("IsArmaxHashV2Active(1) on Mainnet = false, want true")
	}
	if got := GetAntiStallActivationHeight(); got != MainnetProfile.AntiStallActivationHeight {
		t.Errorf("GetAntiStallActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.AntiStallActivationHeight)
	}
	if IsAntiStallActive(1) {
		t.Errorf("IsAntiStallActive(1) on Mainnet = true, want false")
	}
	if got := GetASERTActivationHeight(); got != MainnetProfile.ASERTActivationHeight {
		t.Errorf("GetASERTActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.ASERTActivationHeight)
	}
	if !IsASERTActive(1) {
		t.Errorf("IsASERTActive(1) on Mainnet = false, want true")
	}
	if got := GetBlockBinarySizeActivationHeight(); got != MainnetProfile.BlockBinarySizeActivationHeight {
		t.Errorf("GetBlockBinarySizeActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.BlockBinarySizeActivationHeight)
	}
	if !IsBlockBinarySizeActive(0) {
		t.Errorf("IsBlockBinarySizeActive(0) on Mainnet = false, want true")
	}
	if got := GetMempoolBinaryFeeActivationHeight(); got != MainnetProfile.MempoolBinaryFeeActivationHeight {
		t.Errorf("GetMempoolBinaryFeeActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.MempoolBinaryFeeActivationHeight)
	}
	if !IsMempoolBinaryFeeActive(0) {
		t.Errorf("IsMempoolBinaryFeeActive(0) on Mainnet = false, want true")
	}
	if got := GetFutureTimestampLimitActivationHeight(); got != MainnetProfile.FutureTimestampLimitActivationHeight {
		t.Errorf("GetFutureTimestampLimitActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.FutureTimestampLimitActivationHeight)
	}
	if got := MaxFutureTimestampSeconds(1); got != FutureTimestampLimitSeconds {
		t.Errorf("MaxFutureTimestampSeconds(1) on Mainnet = %d, want %d", got, FutureTimestampLimitSeconds)
	}
	if got := GetTimestampRulesActivationHeight(); got != MainnetProfile.TimestampRulesActivationHeight {
		t.Errorf("GetTimestampRulesActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.TimestampRulesActivationHeight)
	}
	if !IsTimestampRulesActive(1) {
		t.Errorf("IsTimestampRulesActive(1) on Mainnet = false, want true")
	}
	if got := GetTreasurySplitEndHeight(); got != MainnetProfile.TreasurySplitEndHeight {
		t.Errorf("GetTreasurySplitEndHeight on Mainnet = %d, want %d", got, MainnetProfile.TreasurySplitEndHeight)
	}
	if got := GetTreasuryAddress(); got != MainnetProfile.TreasuryAddress {
		t.Errorf("GetTreasuryAddress on Mainnet = %q, want %q", got, MainnetProfile.TreasuryAddress)
	}
	if got := GetMultisigActivationHeight(); got != MainnetProfile.MultisigActivationHeight {
		t.Errorf("GetMultisigActivationHeight on Mainnet = %d, want %d", got, MainnetProfile.MultisigActivationHeight)
	}

	// Verify active Testnet overrides do not leak into cross-profile (!r.isActive()) rules.
	if err := SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	if got := GetTreasurySplitEndHeight(); got != 5 {
		t.Fatalf("expected Testnet active override treasury split end = 5, got %d", got)
	}
	if got := GetMultisigActivationHeight(); got != 99999 {
		t.Fatalf("expected Testnet active override multisig activation = 99999, got %d", got)
	}

	mainnetRules := rulesForNetwork(MainnetProfile.NetworkID)
	if mainnetRules.isActive() {
		t.Fatal("expected mainnetRules.isActive() == false while Testnet is active")
	}
	if got := mainnetRules.treasurySplitEndHeight(); got != MainnetProfile.TreasurySplitEndHeight {
		t.Errorf("cross-profile Mainnet treasurySplitEndHeight leaked override: got %d, want %d", got, MainnetProfile.TreasurySplitEndHeight)
	}
	if got := mainnetRules.treasuryAddress(); got != MainnetProfile.TreasuryAddress {
		t.Errorf("cross-profile Mainnet treasuryAddress leaked override: got %q, want %q", got, MainnetProfile.TreasuryAddress)
	}
	if got := mainnetRules.multisigActivationHeight(); got != MainnetProfile.MultisigActivationHeight {
		t.Errorf("cross-profile Mainnet multisigActivationHeight leaked override: got %d, want %d", got, MainnetProfile.MultisigActivationHeight)
	}

	regtestRules := rulesForNetwork(RegtestProfile.NetworkID)
	if got := regtestRules.treasurySplitEndHeight(); got != RegtestProfile.TreasurySplitEndHeight {
		t.Errorf("cross-profile Regtest treasurySplitEndHeight leaked Testnet override: got %d, want %d", got, RegtestProfile.TreasurySplitEndHeight)
	}
	if got := regtestRules.treasuryAddress(); got != RegtestProfile.TreasuryAddress {
		t.Errorf("cross-profile Regtest treasuryAddress leaked Testnet override: got %q, want %q", got, RegtestProfile.TreasuryAddress)
	}
	if got := regtestRules.multisigActivationHeight(); got != RegtestProfile.MultisigActivationHeight {
		t.Errorf("cross-profile Regtest multisigActivationHeight leaked Testnet override: got %d, want %d", got, RegtestProfile.MultisigActivationHeight)
	}
}

// TestCrossProfile_Full2MBMainnetBlockAndUppercaseTestnetHex verifies that validateBlockContext
// sizes cross-profile blocks and transactions with the chain's own HRP and hex-casing rules:
//  1. A full ~2 MB Mainnet block (ax1... senders) is not inflated by Testnet's armx HRP (+63 B/tx).
//  2. A Testnet block carrying uppercase hex SenderPub/Signature (Option 1A) is not rejected as
//     oversized JSON when evaluated while Mainnet is active.
func TestCrossProfile_Full2MBMainnetBlockAndUppercaseTestnetHex(t *testing.T) {
	LockNetworkForTesting(t)
	SetNetworkForTesting(true)
	SetAllowMainnetForTesting(true)
	EnableLocalMainnet()
	t.Cleanup(func() {
		DisableLocalMainnet()
		SetAllowMainnetForTesting(false)
	})

	// 1. Full ~2 MB Mainnet block validated while Testnet is active.
	if err := SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}

	mainGen := GetMainnetGenesisBlock()
	senderPriv, _, senderAddr := makeProfileKeyAccount(t, MainnetProfile.NetworkID)
	_, _, recipAddr := makeProfileKeyAccount(t, MainnetProfile.NetworkID)

	protoTx := Transaction{
		Sender:    senderAddr,
		Recipient: recipAddr,
		Amount:    CoinUnit,
		Fee:       MinRelayFee * 6,
		Nonce:     1,
	}
	signTxForProfile(t, &protoTx, senderPriv, MainnetProfile.NetworkID)

	mainTxSize := protoTx.binarySizeForProfile(MainnetProfile)
	testnetInflatedSize := protoTx.BinarySize()
	if mainTxSize <= 0 || testnetInflatedSize <= mainTxSize+50 {
		t.Fatalf("expected Testnet active HRP to inflate ax1 tx BinarySize (main=%d, active=%d)", mainTxSize, testnetInflatedSize)
	}

	// Build a Mainnet block whose Mainnet binary size fits within MaxBlockSize (2,000,000 B),
	// while Testnet's active-HRP BinarySize would exceed MaxBlockSize by ~23 KB.
	const userTxCount = 373
	txs := make([]Transaction, 0, userTxCount+1)
	txs = append(txs, Transaction{
		Sender:    "SYSTEM",
		Recipient: MainnetGenesisMiner,
		Amount:    InitialReward,
		Nonce:     1,
		Signature: "REWARD_SIG",
	})
	for i := 1; i <= userTxCount; i++ {
		tx := protoTx
		tx.Nonce = int64(i)
		tx.InvalidateCache()
		txs = append(txs, tx)
	}

	mainBlk := Block{
		Index:        1,
		Timestamp:    mainGen.Timestamp + int64(TargetBlockTimeSeconds),
		PrevHash:     mainGen.Hash,
		Miner:        MainnetGenesisMiner,
		Transactions: txs,
		Target:       MainnetProfile.ArmaxHashPowLimitHex,
		Difficulty:   TargetToDifficulty(mustParseTargetHex(t, MainnetProfile.ArmaxHashPowLimitHex)),
	}
	mainBlk.MerkleRoot = CalculateMerkleRootForNetwork(mainBlk.Transactions, MainnetProfile.NetworkID)

	mainBinSize := mainBlk.binarySizeForProfile(MainnetProfile)
	if mainBinSize <= 0 || mainBinSize > MaxBlockSize {
		t.Fatalf("test fixture Mainnet block size = %d, want (0, %d]", mainBinSize, MaxBlockSize)
	}
	// Confirm that active-profile (Testnet) sizing would have falsely exceeded MaxBlockSize.
	inflatedProbe := mainBlk
	inflatedProbe.InvalidateCache()
	if got := inflatedProbe.BinarySize(); got <= MaxBlockSize {
		t.Fatalf("expected active-Testnet BinarySize to exceed MaxBlockSize (%d), got %d", MaxBlockSize, got)
	}

	err := validateBlockContext(&mainBlk, &mainGen, []Block{mainGen}, true)
	if err != nil && (strings.Contains(err.Error(), "exceeds MaxBlockSize") || strings.Contains(err.Error(), "exceeds MaxTxSize")) {
		t.Fatalf("cross-profile Mainnet 2 MB block falsely rejected on size under active Testnet: %v", err)
	}
	if cached := mainBlk.cachedBinarySize; cached != 0 {
		t.Fatalf("cross-profile validateBlockContext mutated cachedBinarySize to %d", cached)
	}

	// 2. Testnet block at >= BlockBinarySizeActivationHeight with uppercase hex (Option 1A)
	// validated while Mainnet is active.
	if err := SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}

	testPriv, _, testSender := makeProfileKeyAccount(t, TestnetProfile.NetworkID)
	_, _, testRecip := makeProfileKeyAccount(t, TestnetProfile.NetworkID)

	upperTx := Transaction{
		Sender:    testSender,
		Recipient: testRecip,
		Amount:    CoinUnit,
		Fee:       MinRelayFee * 6,
		Nonce:     1,
	}
	signTxForProfile(t, &upperTx, testPriv, TestnetProfile.NetworkID)
	upperTx.SenderPub = strings.ToUpper(upperTx.SenderPub)
	upperTx.Signature = strings.ToUpper(upperTx.Signature)
	upperTx.InvalidateCache()

	// Under active Mainnet, MarshalBinary/BinarySize rejects uppercase hex (returns 0 -> JSON ~11 KB),
	// whereas binarySizeForProfile(TestnetProfile) succeeds in ~5.3 KB.
	if got := upperTx.BinarySize(); got != 0 {
		t.Fatalf("expected active Mainnet BinarySize() to reject uppercase hex (0), got %d", got)
	}
	testBinTxSize := upperTx.binarySizeForProfile(TestnetProfile)
	if testBinTxSize <= 0 || testBinTxSize >= 6000 {
		t.Fatalf("expected Testnet binarySizeForProfile for uppercase hex tx ~5.3 KB, got %d", testBinTxSize)
	}

	// Build a Testnet block with 200 uppercase-hex txs: binary size ~1.06 MB <= 2 MB, JSON ~2.18 MB > 2 MB.
	const upperTxCount = 200
	testTxs := make([]Transaction, 0, upperTxCount+1)
	testTxs = append(testTxs, Transaction{
		Sender:    "SYSTEM",
		Recipient: TestnetGenesisMiner,
		Amount:    InitialReward,
		Nonce:     TestnetProfile.BlockBinarySizeActivationHeight,
		Signature: "REWARD_SIG",
	})
	for i := 1; i <= upperTxCount; i++ {
		tx := upperTx
		tx.Nonce = int64(i)
		tx.InvalidateCache()
		testTxs = append(testTxs, tx)
	}

	testGen := GetTestnetGenesisBlock()
	prevHeight := int(TestnetProfile.BlockBinarySizeActivationHeight) - 1
	prevStub := Block{
		Index:     prevHeight,
		Timestamp: testGen.Timestamp + int64(prevHeight)*int64(TargetBlockTimeSeconds),
		Hash:      strings.Repeat("a", 64),
		Target:    TestnetProfile.ArmaxHashPowLimitHex,
	}
	testBlk := Block{
		Index:        prevHeight + 1,
		Timestamp:    prevStub.Timestamp + int64(TargetBlockTimeSeconds),
		PrevHash:     prevStub.Hash,
		Miner:        TestnetGenesisMiner,
		Transactions: testTxs,
		Target:       TestnetProfile.ArmaxHashPowLimitHex,
		Difficulty:   TargetToDifficulty(mustParseTargetHex(t, TestnetProfile.ArmaxHashPowLimitHex)),
	}
	testBlk.MerkleRoot = CalculateMerkleRootForNetwork(testBlk.Transactions, TestnetProfile.NetworkID)

	if testBlk.Size() <= MaxBlockSize {
		t.Fatalf("test fixture JSON size = %d must exceed MaxBlockSize (%d)", testBlk.Size(), MaxBlockSize)
	}
	if sz := testBlk.binarySizeForProfile(TestnetProfile); sz <= 0 || sz > MaxBlockSize {
		t.Fatalf("test fixture Testnet binary size = %d, want (0, %d]", sz, MaxBlockSize)
	}

	err = validateBlockContext(&testBlk, &prevStub, []Block{testGen}, true)
	if err != nil && (strings.Contains(err.Error(), "exceeds MaxBlockSize") || strings.Contains(err.Error(), "exceeds MaxTxSize")) {
		t.Fatalf("cross-profile Testnet uppercase-hex block falsely rejected on size under active Mainnet: %v", err)
	}
}

// mineCrossProfileTestBlock mines a single valid block on chain using easyTarget for non-Mainnet chains.
func mineCrossProfileTestBlock(t *testing.T, prof NetworkProfile, prev Block, txs []Transaction, target *big.Int) Block {
	t.Helper()
	b := *NewBlock(txs, prev.Hash, prev.Index+1, txs[0].Recipient, target)
	b.Timestamp = prev.Timestamp + int64(TargetBlockTimeSeconds)
	b.MerkleRoot = CalculateMerkleRootForNetwork(b.Transactions, prof.NetworkID)
	for {
		h, err := b.CalculateHashWithErrorForProfile(prof)
		if err != nil {
			t.Fatalf("CalculateHashWithErrorForProfile: %v", err)
		}
		if HashMeetsTarget(h, target) {
			b.Hash = h
			return b
		}
		b.Nonce++
	}
}

// TestCrossProfile_IsChainValid_MaturityRebuildAndResolveForkFallback verifies that:
//  1. IsChainValid resolves CoinbaseMaturity from the chain's own profile (Regtest=1, Testnet=10,
//     Mainnet=100), not the process-wide active profile.
//  2. RebuildState sets State.addressNetID to the chain's Genesis network and succeeds even when
//     a different network profile is globally active.
//  3. ResolveFork's undo-less fallback rebuild sets addressNetID and maturity from the chain's
//     profile and switches forks cleanly across profiles.
func TestCrossProfile_IsChainValid_MaturityRebuildAndResolveForkFallback(t *testing.T) {
	LockNetworkForTesting(t)
	SetNetworkForTesting(true)
	SetAllowMainnetForTesting(true)
	EnableLocalMainnet()
	t.Cleanup(func() {
		DisableLocalMainnet()
		SetAllowMainnetForTesting(false)
		SetTargetOverrideForTesting(nil)
	})

	// Part A: Build a valid Testnet chain (maturity = 10) where miner spends block #1 coinbase
	// at block #11 (10 confirmations), then validate under Mainnet (maturity = 100) and test that
	// a premature spend at block #5 is rejected even while Regtest (maturity = 1) is active.
	if err := SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	easyTarget := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1))
	SetTargetOverrideForTesting(easyTarget)

	minerPriv, _, minerAddr := makeProfileKeyAccount(t, TestnetProfile.NetworkID)
	_, _, recipAddr := makeProfileKeyAccount(t, TestnetProfile.NetworkID)

	testnetGen := GetTestnetGenesisBlock()
	validChain := []Block{testnetGen}
	for h := 1; h <= 10; h++ {
		cb := Transaction{
			Sender:    "SYSTEM",
			Recipient: minerAddr,
			Amount:    InitialReward,
			Nonce:     int64(h),
			Signature: "REWARD_SIG",
		}
		blk := mineCrossProfileTestBlock(t, TestnetProfile, validChain[len(validChain)-1], []Transaction{cb}, easyTarget)
		validChain = append(validChain, blk)
	}

	spendFee := CalculateMinMempoolFee(12_000)
	spendTx := Transaction{
		Sender:    minerAddr,
		Recipient: recipAddr,
		Amount:    CoinUnit,
		Fee:       spendFee,
		Nonce:     1,
	}
	signTxForProfile(t, &spendTx, minerPriv, TestnetProfile.NetworkID)
	cb11 := Transaction{
		Sender:    "SYSTEM",
		Recipient: minerAddr,
		Amount:    InitialReward + spendFee,
		Nonce:     11,
		Signature: "REWARD_SIG",
	}
	blk11 := mineCrossProfileTestBlock(t, TestnetProfile, validChain[len(validChain)-1], []Transaction{cb11, spendTx}, easyTarget)
	validChain = append(validChain, blk11)

	// Validate the Testnet chain (maturity 10) while Mainnet (maturity 100) is active.
	if err := SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}
	bcTestnet := &Blockchain{
		Chain: validChain,
		// Intentionally leave CoinbaseMaturity unset (0) to ensure IsChainValid uses ProfileForNetworkID.
	}
	if !bcTestnet.IsChainValid() {
		t.Fatal("valid Testnet chain (maturity 10 spend at #11) failed IsChainValid while Mainnet (maturity 100) is active")
	}

	// Build a premature-spend Testnet chain (spending #1 coinbase at #5, only 4 confirmations < 10)
	// and validate while Regtest (maturity 1) is active: must be REJECTED under Testnet maturity 10.
	prematureChain := append([]Block(nil), validChain[:5]...)
	cb5 := Transaction{
		Sender:    "SYSTEM",
		Recipient: minerAddr,
		Amount:    InitialReward + spendFee,
		Nonce:     5,
		Signature: "REWARD_SIG",
	}
	blk5 := mineCrossProfileTestBlock(t, TestnetProfile, prematureChain[len(prematureChain)-1], []Transaction{cb5, spendTx}, easyTarget)
	prematureChain = append(prematureChain, blk5)

	if err := SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}
	bcPremature := &Blockchain{Chain: prematureChain}
	if bcPremature.IsChainValid() {
		t.Fatal("premature Testnet spend at #5 (< maturity 10) was falsely accepted while Regtest (maturity 1) is active")
	}

	// Part B: Build a valid Regtest chain (maturity = 1, axrt1... addresses), clear undo history,
	// switch active network to Testnet, and verify RebuildState + ResolveFork fallback both pin
	// addressNetID = RegtestProfile.NetworkID and maturity = 1.
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bcReg := NewBlockchain(1)
	defer bcReg.Close()

	regMinerPriv, _, regMiner := makeProfileKeyAccount(t, RegtestProfile.NetworkID)
	_, _, regRecip := makeProfileKeyAccount(t, RegtestProfile.NetworkID)
	_, _, regForkMiner := makeProfileKeyAccount(t, RegtestProfile.NetworkID)

	regGen := bcReg.Chain[0]
	regTarget := mustParseTargetHex(t, RegtestProfile.PowLimitHex)
	SetTargetOverrideForTesting(regTarget)

	regCB1 := Transaction{Sender: "SYSTEM", Recipient: regMiner, Amount: InitialReward, Nonce: 1, Signature: "REWARD_SIG"}
	regB1 := mineCrossProfileTestBlock(t, RegtestProfile, regGen, []Transaction{regCB1}, regTarget)
	if !bcReg.ValidateAndAddBlock(regB1) {
		t.Fatal("failed to add Regtest block #1")
	}

	regSpend := Transaction{Sender: regMiner, Recipient: regRecip, Amount: 5 * CoinUnit, Fee: spendFee, Nonce: 1}
	signTxForProfile(t, &regSpend, regMinerPriv, RegtestProfile.NetworkID)
	regCB2 := Transaction{Sender: "SYSTEM", Recipient: regMiner, Amount: InitialReward + spendFee, Nonce: 2, Signature: "REWARD_SIG"}
	regB2 := mineCrossProfileTestBlock(t, RegtestProfile, regB1, []Transaction{regCB2, regSpend}, regTarget)
	if !bcReg.ValidateAndAddBlock(regB2) {
		t.Fatal("failed to add Regtest block #2 spending #1 coinbase with maturity 1")
	}

	// Switch active network to Testnet (armx1..., maturity 10) and clear undo history.
	if err := SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	bcReg.CoinbaseMaturity = 0
	bcReg.undoHistory = make(map[int]*BlockUndoRecord)

	if !bcReg.IsChainValid() {
		t.Fatal("Regtest chain (maturity 1 spend at #2) failed IsChainValid while Testnet (maturity 10) is active")
	}

	if err := bcReg.RebuildState(); err != nil {
		t.Fatalf("RebuildState on Regtest chain while Testnet is active failed: %v", err)
	}
	if bcReg.State.addressNetID != RegtestProfile.NetworkID {
		t.Fatalf("RebuildState addressNetID = %q, want %q", bcReg.State.addressNetID, RegtestProfile.NetworkID)
	}
	if got := bcReg.State.GetBalance(regRecip); got != 5*CoinUnit {
		t.Fatalf("RebuildState recipient balance = %d, want %d", got, 5*CoinUnit)
	}

	// Trigger ResolveFork fallback rebuild (undoHistory is empty) with a heavier 3-block Regtest fork
	// branching from ancestor #1 (which includes a maturity-1 spend at #2 and extra block #3).
	forkSpend := Transaction{Sender: regMiner, Recipient: regRecip, Amount: 7 * CoinUnit, Fee: spendFee, Nonce: 1}
	signTxForProfile(t, &forkSpend, regMinerPriv, RegtestProfile.NetworkID)
	forkCB2 := Transaction{Sender: "SYSTEM", Recipient: regForkMiner, Amount: InitialReward + spendFee, Nonce: 2, Signature: "REWARD_SIG"}
	forkB2 := mineCrossProfileTestBlock(t, RegtestProfile, regB1, []Transaction{forkCB2, forkSpend}, regTarget)
	forkCB3 := Transaction{Sender: "SYSTEM", Recipient: regForkMiner, Amount: InitialReward, Nonce: 3, Signature: "REWARD_SIG"}
	forkB3 := mineCrossProfileTestBlock(t, RegtestProfile, forkB2, []Transaction{forkCB3}, regTarget)

	if err := bcReg.ResolveFork(1, []Block{forkB2, forkB3}); err != nil {
		t.Fatalf("ResolveFork fallback rebuild on Regtest chain while Testnet is active failed: %v", err)
	}
	if bcReg.State.addressNetID != RegtestProfile.NetworkID {
		t.Fatalf("ResolveFork fallback addressNetID = %q, want %q", bcReg.State.addressNetID, RegtestProfile.NetworkID)
	}
	if got := bcReg.State.GetBalance(regRecip); got != 7*CoinUnit {
		t.Fatalf("ResolveFork fallback recipient balance = %d, want %d", got, 7*CoinUnit)
	}
}
