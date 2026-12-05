//go:build testhooks

package core

import (
	"testing"
	"time"
)

// TestBlockchainQueries_ConcurrentBlockCommitNoDoubleDeduct holds bc.Lock in the middle of a block
// commit, after the confirmed balance and nonce already include a mempool transaction but before
// the mempool bookkeeping drops it, and checks that the public pending queries wait for the commit
// instead of returning the transaction deducted twice.
func TestBlockchainQueries_ConcurrentBlockCommitNoDoubleDeduct(t *testing.T) {
	useRegtestForMultisig(t)
	addr := newTestAccount(t, "sender").Address
	hexAddr, err := AddressToHex(addr)
	if err != nil {
		t.Fatalf("AddressToHex: %v", err)
	}

	const balance, spend int64 = 1_000, 100
	bc := &Blockchain{
		State:        NewStateManager(),
		pendingSpent: map[string]int64{hexAddr: spend},
		pendingCount: map[string]int64{hexAddr: 1},
	}
	bc.State.Accounts[hexAddr] = AccountState{Balance: balance, Nonce: 5}
	if got := bc.GetPendingBalance(addr); got != balance-spend {
		t.Fatalf("pending balance before commit = %d, want %d", got, balance-spend)
	}
	if got := bc.GetPendingNonce(addr); got != 6 {
		t.Fatalf("pending nonce before commit = %d, want 6", got)
	}

	// Commit in progress: state applied, mempool not yet cleaned.
	bc.Lock.Lock()
	bc.State.Lock.Lock()
	bc.State.Accounts[hexAddr] = AccountState{Balance: balance - spend, Nonce: 6}
	bc.State.Lock.Unlock()

	balCh, nonceCh := make(chan int64, 1), make(chan int64, 1)
	go func() { balCh <- bc.GetPendingBalance(addr) }()
	go func() { nonceCh <- bc.GetPendingNonce(addr) }()
	select {
	case got := <-balCh:
		bc.Lock.Unlock()
		t.Fatalf("GetPendingBalance returned %d during the commit instead of waiting for it", got)
	case got := <-nonceCh:
		bc.Lock.Unlock()
		t.Fatalf("GetPendingNonce returned %d during the commit instead of waiting for it", got)
	case <-time.After(100 * time.Millisecond):
	}

	bc.pendingLock.Lock()
	delete(bc.pendingSpent, hexAddr)
	delete(bc.pendingCount, hexAddr)
	bc.pendingLock.Unlock()
	bc.Lock.Unlock()

	if got := <-balCh; got != balance-spend {
		t.Fatalf("pending balance after commit = %d, want %d", got, balance-spend)
	}
	if got := <-nonceCh; got != 6 {
		t.Fatalf("pending nonce after commit = %d, want 6", got)
	}
}

// TestGetImmatureBalance_FallbackIncludesTreasuryCoinbase checks the chain-scan fallback (used
// when no state manager is attached) counts the tx[1] Treasury coinbase like the state path does.
func TestGetImmatureBalance_FallbackIncludesTreasuryCoinbase(t *testing.T) {
	useRegtestForMultisig(t)
	t.Cleanup(ResetTreasuryOverrides)
	SetTreasurySplitEndHeight(10)
	treasury := GetTreasuryAddress()
	if treasury == "" || !IsTreasurySplitActive(1) {
		t.Fatal("test setup: Treasury split not active at height 1")
	}
	miner := newTestAccount(t, "miner").Address

	share := TreasuryShare(InitialReward)
	block := func(h int) Block {
		return Block{Index: h, Transactions: []Transaction{
			{Sender: "SYSTEM", Recipient: miner, Amount: InitialReward - share, Nonce: int64(h), Signature: "REWARD_SIG"},
			NewTreasuryCoinbase(h, InitialReward),
		}}
	}
	bc := &Blockchain{Chain: []Block{{Index: 0}, block(1), block(2)}, CoinbaseMaturity: 10}

	if got := bc.GetImmatureBalance(treasury); got != 2*share {
		t.Fatalf("Treasury immature balance = %d, want %d", got, 2*share)
	}
	if got := bc.GetImmatureBalance(miner); got != 2*(InitialReward-share) {
		t.Fatalf("miner immature balance = %d, want %d", got, 2*(InitialReward-share))
	}
}
