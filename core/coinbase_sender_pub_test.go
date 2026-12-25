//go:build testhooks

package core

import (
	"path/filepath"
	"strings"
	"testing"
)

// newEasyChain returns a chain on which every hash meets the target.
func newEasyChain(t *testing.T) *Blockchain {
	t.Helper()
	setupEasyTargetForMempoolTest(t)
	bc, err := NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	return bc
}

// tipSuccessor returns a block with a valid header that extends bc's tip with txs.
func tipSuccessor(bc *Blockchain, miner string, txs ...Transaction) *Block {
	tip := bc.GetLatestBlock()
	b := NewBlock(txs, tip.Hash, tip.Index+1, miner, bc.CalculateLWMA1())
	b.Hash = b.CalculateHash()
	return b
}

// TestCoinbaseWithSenderPubHasNoBinaryForm checks that the binary encoding refuses what it cannot
// represent, so that such a transaction and its block are measured by their JSON size.
func TestCoinbaseWithSenderPubHasNoBinaryForm(t *testing.T) {
	LockNetworkForTesting(t)
	SetBlockBinarySizeActivationHeight(0)
	miner := newTestAccount(t, "miner").Address

	for _, sender := range []string{"SYSTEM", "system"} {
		for _, key := range []string{"00", strings.Repeat("a", 2*MaxTxSize)} {
			tx := Transaction{Sender: sender, SenderPub: key, Recipient: miner, Amount: InitialReward, Nonce: 1, Signature: "REWARD_SIG"}
			if _, err := tx.MarshalBinary(); err == nil {
				t.Errorf("%s with a key of %d characters: MarshalBinary succeeded", sender, len(key))
			}
			if got, want := EffectiveTxSize(&tx, 1), tx.Size(); got != want {
				t.Errorf("%s with a key of %d characters: effective size %d, want the JSON size %d", sender, len(key), got, want)
			}
			b := NewBlock([]Transaction{tx}, strings.Repeat("ab", 32), 1, miner, DifficultyToTarget(1))
			if _, err := b.MarshalBinary(); err == nil {
				t.Errorf("%s with a key of %d characters: block MarshalBinary succeeded", sender, len(key))
			}
			if got, want := EffectiveBlockSize(b), b.Size(); got != want {
				t.Errorf("%s with a key of %d characters: effective block size %d, want the JSON size %d", sender, len(key), got, want)
			}
		}
	}
}

// checkProtocolSenderVerdict expects every check of b to end with wantErr, or to pass when it is
// empty. The checks before the state must agree with VerifyAndApplyBlock, which decides alone
// whether a block is valid.
func checkProtocolSenderVerdict(t *testing.T, bc *Blockchain, b *Block, wantErr string) {
	t.Helper()
	_, structureErr := bc.PreCheckBlockStructure(b)
	preCheckErr := bc.PreCheckBlock(b)
	if wantErr != "" && b.cachedSize != 0 {
		t.Error("the block was serialized to JSON before it was refused")
	}
	validateErr := bc.ValidateBlock(*b)
	for name, err := range map[string]error{
		"PreCheckBlockStructure": structureErr,
		"PreCheckBlock":          preCheckErr,
		"ValidateBlock":          validateErr,
	} {
		switch {
		case wantErr == "" && err != nil:
			t.Errorf("%s refused a valid block: %v", name, err)
		case wantErr != "" && err == nil:
			t.Errorf("%s accepted the block, want %q", name, wantErr)
		case wantErr != "" && (!strings.Contains(err.Error(), wantErr) || strings.Contains(err.Error(), "state validation failed")):
			t.Errorf("%s: %v, want %q before the state is used", name, err, wantErr)
		}
	}
	reward := CalculateBlockRewardGivenSupply(b.Index, bc.GetCirculatingSupply())
	stateErr := bc.State.Clone().VerifyAndApplyBlock(b, reward, bc.GetCoinbaseMaturity())
	if (stateErr == nil) != (wantErr == "") {
		t.Errorf("VerifyAndApplyBlock: %v, want an error: %v", stateErr, wantErr != "")
	}
}

// TestBlockChecksCoverProtocolSenders checks coinbase keys and the position of SYSTEM senders with
// both ways of measuring a block.
func TestBlockChecksCoverProtocolSenders(t *testing.T) {
	LockNetworkForTesting(t)
	bc := newEasyChain(t)
	miner, other := newTestAccount(t, "miner").Address, newTestAccount(t, "other").Address
	coinbase := func(sender, key string) Transaction {
		return Transaction{Sender: sender, SenderPub: key, Recipient: miner, Amount: InitialReward, Nonce: 1, Signature: "REWARD_SIG"}
	}
	second := func(sender, key string) Transaction {
		return Transaction{Sender: sender, SenderPub: key, Recipient: other, Amount: 1, Nonce: 1, Signature: "REWARD_SIG"}
	}
	long := strings.Repeat("a", 2*MaxTxSize)

	for _, sizing := range []struct {
		name       string
		activation int64
	}{{"JSON size", -1}, {"binary size", 0}} {
		for _, tc := range []struct {
			name    string
			txs     []Transaction
			wantErr string
		}{
			{"valid coinbase", []Transaction{coinbase("SYSTEM", "")}, ""},
			{"coinbase with a short key", []Transaction{coinbase("SYSTEM", "00")}, "sender_pub must be empty"},
			{"coinbase with a long key", []Transaction{coinbase("SYSTEM", long)}, "sender_pub must be empty"},
			{"second SYSTEM transaction", []Transaction{coinbase("SYSTEM", ""), second("SYSTEM", "")}, "illegal SYSTEM sender"},
			{"second SYSTEM transaction with a long key", []Transaction{coinbase("SYSTEM", ""), second("SYSTEM", long)}, "illegal SYSTEM sender"},
			{"second transaction in lower case", []Transaction{coinbase("SYSTEM", ""), second("system", long)}, "illegal SYSTEM sender"},
		} {
			t.Run(sizing.name+"/"+tc.name, func(t *testing.T) {
				SetBlockBinarySizeActivationHeight(sizing.activation)
				checkProtocolSenderVerdict(t, bc, tipSuccessor(bc, miner, tc.txs...), tc.wantErr)
			})
		}
	}
}

// TestBlockChecksAllowTreasuryCoinbase checks that the second coinbase stays valid while the
// treasury split is active, and only then.
func TestBlockChecksAllowTreasuryCoinbase(t *testing.T) {
	useRegtestForMultisig(t)
	SetBlockBinarySizeActivationHeight(0)
	bc := newEasyChain(t)
	miner := newTestAccount(t, "miner").Address
	SetTreasurySplitEndHeight(10)
	split := Transaction{Sender: "SYSTEM", Recipient: miner, Amount: InitialReward - TreasuryShare(InitialReward), Nonce: 1, Signature: "REWARD_SIG"}
	treasury := NewTreasuryCoinbase(1, InitialReward)
	withKey := treasury
	withKey.SenderPub = strings.Repeat("a", 2*MaxTxSize)
	third := treasury
	third.Amount = 1

	for _, tc := range []struct {
		name     string
		splitEnd int64
		txs      []Transaction
		wantErr  string
	}{
		{"both coinbases", 10, []Transaction{split, treasury}, ""},
		{"treasury coinbase with a key", 10, []Transaction{split, withKey}, "sender_pub must be empty"},
		{"third SYSTEM transaction", 10, []Transaction{split, treasury, third}, "illegal SYSTEM sender"},
		{"treasury coinbase without the split", -1, []Transaction{split, treasury}, "illegal SYSTEM sender"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetTreasurySplitEndHeight(tc.splitEnd)
			checkProtocolSenderVerdict(t, bc, tipSuccessor(bc, miner, tc.txs...), tc.wantErr)
		})
	}
}
