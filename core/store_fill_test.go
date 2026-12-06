package core

import (
	"encoding/json"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// appendSyntheticBlocks writes n linked coinbase-only blocks at heights 1..n through
// SaveBlockToStore, one transaction per block. bc needs only StoragePath and cachedWork.
func appendSyntheticBlocks(t *testing.T, bc *Blockchain, n int) []Block {
	t.Helper()
	blocks := make([]Block, 0, n)
	prev := strings.Repeat("0", 64)
	for h := 1; h <= n; h++ {
		b := Block{
			Index:      h,
			Timestamp:  1_700_000_000 + int64(h),
			PrevHash:   prev,
			MerkleRoot: strings.Repeat("ab", 32),
			Miner:      GenesisMiner,
			Target:     fmt.Sprintf("%064x", DifficultyToTarget(1)),
			Transactions: []Transaction{{
				Sender: "SYSTEM", Recipient: GenesisMiner, Amount: InitialReward, Nonce: int64(h), Signature: "REWARD_SIG",
			}},
		}
		b.Hash = b.CalculateHash()
		if err := bc.SaveBlockToStore(&b, &BlockUndoRecord{}); err != nil {
			t.Fatalf("SaveBlockToStore #%d: %v", h, err)
		}
		blocks = append(blocks, b)
		prev = b.Hash
	}
	return blocks
}

func leafFill(st bolt.BucketStats) float64 {
	if st.LeafAlloc == 0 {
		return 0
	}
	return float64(st.LeafInuse) / float64(st.LeafAlloc)
}

// TestStoreAppendBuckets_PageFill appends blocks through SaveBlockToStore, one transaction per
// block as a running node does, and checks the height-keyed buckets against bbolt's default split
// point. Small records (chainwork) must fill leaf pages to at least 80 %. Block records of about
// 1.7 KB fit only two per 4 KiB page, so they cannot reach that; they must instead clearly beat the
// same records written with the default fill.
func TestStoreAppendBuckets_PageFill(t *testing.T) {
	dir := t.TempDir()
	bc := &Blockchain{StoragePath: filepath.Join(dir, "blockchain.db"), cachedWork: big.NewInt(1)}
	defer bc.Close()

	blocks := appendSyntheticBlocks(t, bc, 600)

	var blocksFill, chainworkFill float64
	db, err := bc.getStoreDB()
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := db.View(func(tx *bolt.Tx) error {
		blocksFill = leafFill(tx.Bucket(bktBlocks).Stats())
		chainworkFill = leafFill(tx.Bucket(bktChainwork).Stats())
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Control: the same block records appended with bbolt's default fill.
	ctl, err := bolt.Open(filepath.Join(dir, "control.db"), 0600, nil)
	if err != nil {
		t.Fatalf("open control db: %v", err)
	}
	defer ctl.Close()
	ctl.NoSync = true
	for _, b := range blocks {
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := ctl.Update(func(tx *bolt.Tx) error {
			bkt, err := tx.CreateBucketIfNotExists(bktBlocks)
			if err != nil {
				return err
			}
			return bkt.Put(uint64ToBytes(uint64(b.Index)), encodeRecord(data))
		}); err != nil {
			t.Fatalf("control put: %v", err)
		}
	}
	var defaultFill float64
	_ = ctl.View(func(tx *bolt.Tx) error {
		defaultFill = leafFill(tx.Bucket(bktBlocks).Stats())
		return nil
	})

	if chainworkFill < 0.8 {
		t.Errorf("chainwork leaf fill = %.2f, want >= 0.80", chainworkFill)
	}
	if blocksFill < defaultFill+0.1 {
		t.Errorf("blocks leaf fill = %.2f, want at least 0.10 above the default-fill control (%.2f)", blocksFill, defaultFill)
	}
	t.Logf("leaf fill: blocks %.2f (default fill %.2f), chainwork %.2f", blocksFill, defaultFill, chainworkFill)
}
