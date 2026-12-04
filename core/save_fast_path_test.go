package core

import (
	"encoding/json"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// TestSaveToFile_SkipsFullRewriteWhenStoreMatchesTip checks that SaveToFile returns without the
// full O(N) pass when blocks were already written incrementally and the store's tip matches the
// chain, and that it still runs the full pass (repairing older heights) when the tip differs.
func TestSaveToFile_SkipsFullRewriteWhenStoreMatchesTip(t *testing.T) {
	setupC24EasyTarget(t)
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	bc, err := NewBlockchainWithStoragePath(1, filepath.Join(dir, "blockchain.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	defer bc.Close()
	for i := 0; i < 5; i++ {
		if _, err := bc.MineBlockWithErr(GenesisMiner); err != nil {
			t.Fatalf("mine %d: %v", i, err)
		}
	}
	if !bc.storeMatchesTip() {
		t.Fatal("store does not match the tip after incremental block saves")
	}

	// Plant a stale record at height 1. Only a full pass re-reads and rewrites old heights.
	stale := bc.Chain[1]
	stale.Hash = "00" + stale.Hash[2:]
	putBlockRecord(t, bc, 1, stale)

	if err := bc.SaveToFile(); err != nil {
		t.Fatalf("SaveToFile: %v", err)
	}
	if got := readBlockRecord(t, bc, 1); got.Hash != stale.Hash {
		t.Fatal("SaveToFile rewrote height 1 although the store already matched the tip")
	}

	// Move the stored tip height back: the store no longer matches and the full pass must run.
	db, err := bc.getStoreDB()
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktMeta).Put(keyTipHeight, uint64ToBytes(uint64(len(bc.Chain)-2)))
	}); err != nil {
		t.Fatalf("rewind tip height: %v", err)
	}
	if bc.storeMatchesTip() {
		t.Fatal("storeMatchesTip ignored a stale tip height")
	}
	if err := bc.SaveToFile(); err != nil {
		t.Fatalf("SaveToFile (full pass): %v", err)
	}
	if got := readBlockRecord(t, bc, 1); got.Hash != bc.Chain[1].Hash {
		t.Fatal("full pass did not repair height 1")
	}
	if !bc.storeMatchesTip() {
		t.Fatal("store does not match the tip after the full pass")
	}
}

func putBlockRecord(t *testing.T, bc *Blockchain, height uint64, b Block) {
	t.Helper()
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal block: %v", err)
	}
	db, err := bc.getStoreDB()
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktBlocks).Put(uint64ToBytes(height), encodeRecord(data))
	}); err != nil {
		t.Fatalf("put block %d: %v", height, err)
	}
}

func readBlockRecord(t *testing.T, bc *Blockchain, height uint64) Block {
	t.Helper()
	db, err := bc.getStoreDB()
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	var b Block
	if err := db.View(func(tx *bolt.Tx) error {
		return unmarshalRecord(tx.Bucket(bktBlocks).Get(uint64ToBytes(height)), &b)
	}); err != nil {
		t.Fatalf("read block %d: %v", height, err)
	}
	return b
}
