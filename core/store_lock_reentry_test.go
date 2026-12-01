package core

import (
	"strings"
	"testing"
	"time"
)

// waitForPendingWriter blocks until a writer is queued on bc.Lock while the caller holds RLock.
// sync.RWMutex.TryRLock fails exactly when a writer holds or waits for the lock.
func waitForPendingWriter(t *testing.T, bc *Blockchain) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !bc.Lock.TryRLock() {
			return
		}
		bc.Lock.RUnlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatal("writer never queued on bc.Lock")
}

// TestGetBlockByHashUnsafe_DoesNotReacquireLockWithPendingWriter holds bc.Lock.RLock, queues a
// writer, and checks that the lookup used by callers already holding the lock still returns.
// A nested RLock at that point blocks behind the writer, which in turn waits for the outer RLock.
func TestGetBlockByHashUnsafe_DoesNotReacquireLockWithPendingWriter(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bc := NewBlockchain(1)
	defer bc.Close()
	genesisHash := bc.GetLatestBlock().Hash
	missingHash := strings.Repeat("ab", 32)

	bc.Lock.RLock()
	writerDone := make(chan struct{})
	go func() {
		bc.Lock.Lock()
		//lint:ignore SA2001 the writer only needs to queue behind the reader and then release
		bc.Lock.Unlock()
		close(writerDone)
	}()
	waitForPendingWriter(t, bc)

	type result struct {
		found   *Block
		missErr error
	}
	lookups := make(chan result, 1)
	go func() {
		found, _ := bc.GetBlockByHashUnsafe(genesisHash)
		_, missErr := bc.GetBlockByHashUnsafe(missingHash)
		lookups <- result{found: found, missErr: missErr}
	}()

	select {
	case r := <-lookups:
		bc.Lock.RUnlock()
		if r.found == nil || r.found.Hash != genesisHash {
			t.Errorf("GetBlockByHashUnsafe(genesis) = %v, want the genesis block", r.found)
		}
		if r.missErr == nil {
			t.Error("GetBlockByHashUnsafe(unknown hash) returned no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("GetBlockByHashUnsafe blocked on bc.Lock while the caller held RLock and a writer was queued")
	}

	select {
	case <-writerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("queued writer never acquired bc.Lock after the reader released it")
	}

	// The locking variant keeps its behaviour for callers that do not hold the lock.
	if b, err := bc.GetBlockByHash(strings.ToUpper(genesisHash)); err != nil || b.Hash != genesisHash {
		t.Errorf("GetBlockByHash(genesis) = %v, %v", b, err)
	}
	if _, err := bc.GetBlockByHash("not-a-hash"); err == nil {
		t.Error("GetBlockByHash accepted a malformed hash")
	}
}
