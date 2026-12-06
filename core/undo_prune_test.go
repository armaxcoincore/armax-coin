package core

import (
	"encoding/json"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// undoKeys returns the heights that have an undo record in the store.
func undoKeys(t *testing.T, bc *Blockchain) []uint64 {
	t.Helper()
	db, err := bc.getStoreDB()
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	var keys []uint64
	if err := db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bktUndo).ForEach(func(k, _ []byte) error {
			keys = append(keys, bytesToUint64(k))
			return nil
		})
	}); err != nil {
		t.Fatalf("read undo keys: %v", err)
	}
	return keys
}

// putLegacyUndo writes undo records at the given heights, as versions that pruned only one key
// per block left them behind.
func putLegacyUndo(t *testing.T, bc *Blockchain, heights []uint64) {
	t.Helper()
	data, err := json.Marshal(&BlockUndoRecord{})
	if err != nil {
		t.Fatalf("marshal undo: %v", err)
	}
	db, err := bc.getStoreDB()
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, h := range heights {
			if err := tx.Bucket(bktUndo).Put(uint64ToBytes(h), encodeRecord(data)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("put legacy undo: %v", err)
	}
}

// makeDenseForkBlocks is makeForkBlocks with one second between blocks, so a fork hundreds of
// blocks long stays within the future-timestamp limit.
func makeDenseForkBlocks(bc *Blockchain, prev Block, n int, miner string) []Block {
	out := make([]Block, 0, n)
	for i := 0; i < n; i++ {
		idx := prev.Index + 1
		target := bc.CalculateLWMA1()
		b := *NewBlock([]Transaction{{
			Sender:    "SYSTEM",
			Recipient: miner,
			Amount:    InitialReward,
			Nonce:     int64(idx),
			Signature: "REWARD_SIG",
		}}, prev.Hash, idx, miner, target)
		b.Timestamp = prev.Timestamp + 1
		for {
			b.Hash = b.CalculateHash()
			if HashMeetsTarget(b.Hash, target) {
				break
			}
			b.Nonce++
		}
		out = append(out, b)
		prev = b
	}
	return out
}

func assertUndoWindow(t *testing.T, label string, keys []uint64, tip int) {
	t.Helper()
	cutoff := uint64(tip - UndoRecordRetention)
	for _, k := range keys {
		if k <= cutoff {
			t.Fatalf("%s: undo record at height %d survived (retention keeps heights > %d)", label, k, cutoff)
		}
	}
}

// legacyHeightsUpTo returns heights 0..cutoff, the records an older version could have left.
func legacyHeightsUpTo(cutoff int) []uint64 {
	out := make([]uint64, 0, cutoff+1)
	for h := 0; h <= cutoff; h++ {
		out = append(out, uint64(h))
	}
	return out
}

// TestUndoRetention_PruningOnSaveAndOpenKeepsDeepReorg mines past the retention window once and
// checks, in order: connecting a block removes every undo record outside the window, including ones
// an older version left behind; reopening the store removes such a backlog; and a reorganization as
// deep as MaxReorganizationDepth still succeeds after the pruning.
func TestUndoRetention_PruningOnSaveAndOpenKeepsDeepReorg(t *testing.T) {
	setupC24EasyTarget(t)
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	path := filepath.Join(dir, "blockchain.db")
	bc, err := NewBlockchainWithStoragePath(1, path)
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	for len(bc.Chain) <= UndoRecordRetention+20 {
		if _, err := bc.MineBlockWithErr(GenesisMiner); err != nil {
			t.Fatalf("mine: %v", err)
		}
	}

	t.Run("SaveBlockToStore_PrunesAllUndoOutsideRetention", func(t *testing.T) {
		putLegacyUndo(t, bc, legacyHeightsUpTo(bc.Chain[len(bc.Chain)-1].Index-UndoRecordRetention))
		if _, err := bc.MineBlockWithErr(GenesisMiner); err != nil {
			t.Fatalf("mine: %v", err)
		}
		keys := undoKeys(t, bc)
		assertUndoWindow(t, "after block save", keys, bc.Chain[len(bc.Chain)-1].Index)
		if len(keys) != UndoRecordRetention {
			t.Fatalf("undo records after block save = %d, want the full window of %d", len(keys), UndoRecordRetention)
		}
	})

	tip := bc.Chain[len(bc.Chain)-1].Index
	putLegacyUndo(t, bc, legacyHeightsUpTo(tip-UndoRecordRetention))
	if err := bc.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	reopened, err := NewBlockchainWithStoragePath(1, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()

	t.Run("OpenBlockchain_PrunesLegacyUndoBacklog", func(t *testing.T) {
		keys := undoKeys(t, reopened)
		assertUndoWindow(t, "after reopen", keys, tip)
		if len(keys) != UndoRecordRetention {
			t.Fatalf("undo records after reopen = %d, want the full window of %d", len(keys), UndoRecordRetention)
		}
	})

	t.Run("ReorgAtMaxDepthAfterPruning", func(t *testing.T) {
		ancestor := len(reopened.Chain) - 1 - MaxReorganizationDepth
		fork := makeDenseForkBlocks(reopened, reopened.Chain[ancestor], MaxReorganizationDepth+1, altMinerA)
		if err := reopened.ResolveFork(ancestor, fork); err != nil {
			t.Fatalf("reorg of depth %d after pruning: %v", MaxReorganizationDepth, err)
		}
		if got := reopened.Chain[len(reopened.Chain)-1].Hash; got != fork[len(fork)-1].Hash {
			t.Fatal("reorg did not switch to the fork tip")
		}
	})
}

// TestPruneUndoBacklog_DeletesInBatches checks that a backlog larger than one batch is removed
// completely across several transactions and that the retention window is untouched.
func TestPruneUndoBacklog_DeletesInBatches(t *testing.T) {
	dir := t.TempDir()
	const tip = 5000
	bc := &Blockchain{StoragePath: filepath.Join(dir, "blockchain.db"), Chain: []Block{{Index: tip}}}
	defer bc.Close()
	cutoff := tip - UndoRecordRetention // 3560 records to prune: more than three batches
	putLegacyUndo(t, bc, legacyHeightsUpTo(tip))

	n, err := bc.pruneUndoBacklog()
	if err != nil {
		t.Fatalf("pruneUndoBacklog: %v", err)
	}
	if n != cutoff+1 {
		t.Fatalf("pruned %d records, want %d", n, cutoff+1)
	}
	keys := undoKeys(t, bc)
	assertUndoWindow(t, "after backlog prune", keys, tip)
	if len(keys) != UndoRecordRetention {
		t.Fatalf("undo records left = %d, want %d", len(keys), UndoRecordRetention)
	}
}
