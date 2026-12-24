package core

import (
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newFileBackedForkChain returns a chain stored under a temporary directory, and its database path.
func newFileBackedForkChain(t *testing.T) (*Blockchain, string) {
	t.Helper()
	setupC24EasyTarget(t)
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	path := filepath.Join(dir, "blockchain.db")
	bc, err := NewBlockchainWithStoragePath(1, path)
	if err != nil {
		t.Fatalf("NewBlockchainWithStoragePath: %v", err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	return bc, path
}

func mineTestBlocks(t *testing.T, bc *Blockchain, miner string, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		if _, err := bc.MineBlockWithErr(miner); err != nil {
			t.Fatalf("mine block #%d: %v", len(bc.Chain), err)
		}
	}
}

// assertStateMatchesReplay compares the live accounts with a replay of the live chain from Genesis.
func assertStateMatchesReplay(t *testing.T, bc *Blockchain) {
	t.Helper()
	bc.Lock.RLock()
	chain := append([]Block(nil), bc.Chain...)
	live := bc.State.Clone()
	bc.Lock.RUnlock()

	want := replayStateFromGenesis(t, bc, chain)
	if len(live.Accounts) != len(want.Accounts) {
		t.Errorf("account count = %d, replay from genesis = %d", len(live.Accounts), len(want.Accounts))
	}
	for addr, exp := range want.Accounts {
		got := live.Accounts[addr]
		if got.Balance != exp.Balance || got.Nonce != exp.Nonce {
			t.Errorf("account %s = balance %d nonce %d, replay from genesis = balance %d nonce %d",
				addr, got.Balance, got.Nonce, exp.Balance, exp.Nonce)
		}
	}
}

// TestResolveFork_InvalidHeaderRejectedBeforeStateWork submits heavier-looking branches with one
// invalid block and checks that they are refused before the state is cloned or rolled back.
func TestResolveFork_InvalidHeaderRejectedBeforeStateWork(t *testing.T) {
	bc, _ := newFileBackedForkChain(t)
	mineTestBlocks(t, bc, newTestAccount(t, "local").Address, 4)
	const ancestor = 1
	branch := buildCoinbaseOnlyFork(t, bc, bc.Chain[ancestor], ancestor+1, 7, newTestAccount(t, "fork").Address)

	// alter changes the block at position pos, gives it the hash of its new header and drops the
	// blocks after it, so that block is the only invalid one in the branch.
	alter := func(pos int, change func(b *Block)) []Block {
		blocks := append([]Block(nil), branch[:pos+1]...)
		change(&blocks[pos])
		blocks[pos].Hash = blocks[pos].CalculateHash()
		return blocks
	}
	claimHighestWork := func(b *Block) { b.Target = fmt.Sprintf("%064x", 1) }
	wrongHash := append([]Block(nil), branch...)
	wrongHash[len(wrongHash)-1].Hash = strings.Repeat("ab", 32)

	cases := map[string][]Block{
		"first block claims the hardest target": alter(0, claimHighestWork),
		"later block claims the hardest target": alter(2, claimHighestWork),
		"later block has a foreign hash":        wrongHash,
		"later block has a wrong merkle root":   alter(5, func(b *Block) { b.MerkleRoot = strings.Repeat("cd", 32) }),
		"later block is in the future":          alter(5, func(b *Block) { b.Timestamp = time.Now().Unix() + 100_000 }),
	}

	var rollbackSteps atomic.Int32
	resolveForkRollbackStepHook = func(int) { rollbackSteps.Add(1) }
	t.Cleanup(func() { resolveForkRollbackStepHook = nil })

	tip := bc.GetLatestBlock().Hash
	for name, blocks := range cases {
		t.Run(name, func(t *testing.T) {
			rollbackSteps.Store(0)
			clones := atomic.LoadInt64(&CloneCount)
			err := bc.ResolveFork(ancestor, blocks)
			if err == nil || !strings.Contains(err.Error(), "validation failed") {
				t.Fatalf("ResolveFork error = %v, want a header validation failure", err)
			}
			if got := atomic.LoadInt64(&CloneCount) - clones; got != 0 {
				t.Errorf("state was cloned %d times for an invalid branch", got)
			}
			if got := rollbackSteps.Load(); got != 0 {
				t.Errorf("state was rolled back %d steps for an invalid branch", got)
			}
			if got := bc.GetLatestBlock().Hash; got != tip {
				t.Errorf("tip changed to %s", got)
			}
		})
	}

	// The unaltered branch is still adopted, using the undo records.
	rollbackSteps.Store(0)
	if err := bc.ResolveFork(ancestor, branch); err != nil {
		t.Fatalf("ResolveFork(valid branch): %v", err)
	}
	if got := rollbackSteps.Load(); got != 3 {
		t.Errorf("rollback steps = %d, want 3", got)
	}
	assertStateMatchesReplay(t, bc)
}

// TestResolveFork_TipGrowsDuringHeaderChecks extends the local chain while the candidate headers
// are being checked, when bc.Lock is not held. The block added in between must be rolled back too.
func TestResolveFork_TipGrowsDuringHeaderChecks(t *testing.T) {
	bc, _ := newFileBackedForkChain(t)
	mineTestBlocks(t, bc, newTestAccount(t, "local").Address, 4)
	late := buildCoinbaseOnlyFork(t, bc, bc.Chain[4], 5, 5, newTestAccount(t, "late").Address)[0]
	branch := buildCoinbaseOnlyFork(t, bc, bc.Chain[1], 2, 9, newTestAccount(t, "fork").Address)

	var added atomic.Bool
	easyTarget := targetOverrideHook
	targetOverrideHook = func() *big.Int {
		// The first header is checked under the read lock; act on the first call made without it.
		if !added.Load() && bc.Lock.TryLock() {
			bc.Lock.Unlock()
			added.Store(true)
			if ok, err := bc.ValidateAndAddBlockWithError(late); !ok {
				t.Errorf("extending the local chain: %v", err)
			}
		}
		return easyTarget()
	}

	if err := bc.ResolveFork(1, branch); err != nil {
		t.Fatalf("ResolveFork: %v", err)
	}
	if !added.Load() {
		t.Fatal("test setup: the local chain was never extended")
	}
	if got, want := bc.GetLatestBlock().Hash, branch[len(branch)-1].Hash; got != want {
		t.Fatalf("tip = %s, want %s", got, want)
	}
	assertStateMatchesReplay(t, bc)
}

// TestResolveFork_FirstReorgAfterRestartUsesStoredUndo reopens a chain from disk, which leaves the
// undo cache empty and the store closed, and checks that the first reorganization rolls the state
// back with the stored undo records instead of replaying the chain from Genesis.
func TestResolveFork_FirstReorgAfterRestartUsesStoredUndo(t *testing.T) {
	bc, path := newFileBackedForkChain(t)
	sender, recipient := newTestAccount(t, "sender"), newTestAccount(t, "recipient")
	mineTestBlocks(t, bc, sender.Address, bc.GetCoinbaseMaturity()+2)
	ancestor := bc.GetLatestBlock().Index

	// The orphaned blocks move coins as well, so their undo records hold more than the miner.
	tx := Transaction{
		Sender:    sender.Address,
		SenderPub: sender.PubHex,
		Recipient: recipient.Address,
		Amount:    10 * CoinUnit,
		Fee:       MinRelayFee * 12,
		Nonce:     1,
		Type:      TxTypeStandard,
	}
	if err := tx.Sign(sender.PrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if ok, msg := bc.AddTransaction(tx); !ok {
		t.Fatalf("AddTransaction: %s", msg)
	}
	mineTestBlocks(t, bc, newTestAccount(t, "orphaned").Address, 3)
	if bc.State.GetBalance(recipient.Address) != tx.Amount {
		t.Fatal("test setup: the transfer was not mined")
	}
	branch := buildCoinbaseOnlyFork(t, bc, bc.Chain[ancestor], ancestor+1, ancestor+5, newTestAccount(t, "fork").Address)
	wantUndo, err := bc.GetBlockUndoRecord(ancestor + 1)
	if err != nil {
		t.Fatalf("undo record before restart: %v", err)
	}
	if err := bc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := NewBlockchainWithStoragePath(1, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if reopened.hasOpenStoreDB() || len(reopened.undoHistory) != 0 {
		t.Fatal("test setup: a reopened chain is expected to start without a store handle or undo cache")
	}
	if got, err := reopened.GetBlockUndoRecord(ancestor + 1); err != nil {
		t.Fatalf("undo record after restart: %v", err)
	} else if !reflect.DeepEqual(got.PrevAccs, wantUndo.PrevAccs) {
		t.Fatalf("undo record after restart = %+v, want %+v", got.PrevAccs, wantUndo.PrevAccs)
	}

	var rolledBack []int
	resolveForkRollbackStepHook = func(height int) { rolledBack = append(rolledBack, height) }
	t.Cleanup(func() { resolveForkRollbackStepHook = nil })
	if err := reopened.ResolveFork(ancestor, branch); err != nil {
		t.Fatalf("ResolveFork after restart: %v", err)
	}
	if want := []int{ancestor + 3, ancestor + 2, ancestor + 1}; !reflect.DeepEqual(rolledBack, want) {
		t.Fatalf("heights rolled back with undo records = %v, want %v", rolledBack, want)
	}
	if got := reopened.State.GetBalance(recipient.Address); got != 0 {
		t.Errorf("recipient keeps %d from the orphaned transfer", got)
	}
	assertStateMatchesReplay(t, reopened)
}

// TestGetBlockUndoRecord_NeverCreatesStore checks that the lookup opens no database for chains that
// have none, and does not mark their store as failed.
func TestGetBlockUndoRecord_NeverCreatesStore(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	for _, path := range []string{"", ":memory:", "IN_MEMORY"} {
		bc := &Blockchain{StoragePath: path}
		if _, err := bc.GetBlockUndoRecord(1); err == nil {
			t.Errorf("path %q: found an undo record in an empty chain", path)
		}
		if bc.hasOpenStoreDB() || bc.isStoreFailed() {
			t.Errorf("path %q: open = %v, failed = %v, want neither", path, bc.hasOpenStoreDB(), bc.isStoreFailed())
		}
		if _, err := os.Stat(GetDBPath()); !os.IsNotExist(err) {
			t.Fatalf("path %q: the default database file was created (stat error %v)", path, err)
		}
	}
}
