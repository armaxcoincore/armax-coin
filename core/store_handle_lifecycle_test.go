package core

import (
	"path/filepath"
	"sync"
	"testing"
)

// TestBlockchainStore_ConcurrentReadAndCloseNoReopen verifies that store lookups racing with Close
// neither use the handle after it is closed (the race detector reports that) nor reopen the
// database once Close has returned.
func TestBlockchainStore_ConcurrentReadAndCloseNoReopen(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bc, err := NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	bc.Lock.RLock()
	genesis := bc.Chain[0]
	bc.Lock.RUnlock()
	if len(genesis.Transactions) == 0 {
		t.Fatal("test setup: genesis has no transactions")
	}
	txHash := genesis.Transactions[0].HashHex()
	if _, err := bc.GetBlockByHash(genesis.Hash); err != nil {
		t.Fatalf("test setup: genesis lookup: %v", err)
	}
	if !bc.hasOpenStoreDB() {
		t.Fatal("test setup: store handle not open")
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 200; j++ {
				_, _ = bc.GetBlockByHash(genesis.Hash)
				_, _, _, _, _ = bc.GetTransactionByHash(txHash)
				_, _ = bc.GetBlockUndoRecord(0)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		if err := bc.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	close(start)
	wg.Wait()

	// Lookups after Close must still answer from memory, but never reopen the file.
	if _, err := bc.GetBlockByHash(genesis.Hash); err != nil {
		t.Fatalf("genesis lookup after Close: %v", err)
	}
	_, _, _, _, _ = bc.GetTransactionByHash(txHash)
	if bc.hasOpenStoreDB() {
		t.Fatal("a lookup after Close reopened the database")
	}
	if _, release, err := bc.acquireStoreDB(); err == nil {
		release()
		t.Fatal("acquireStoreDB succeeded after Close")
	}
}
