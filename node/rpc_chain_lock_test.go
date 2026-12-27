package node

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestRPCHandler_ConcurrentStatsAndMiningInfoChainRace verifies that /stats, /getmininginfo, /chain
// and /history read bc.Chain only under the chain read lock while blocks are appended concurrently.
// The data race it guards against is reported by the race detector (go test -race).
func TestRPCHandler_ConcurrentStatsAndMiningInfoChainRace(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())

	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	defer bc.Close()
	handler := NewRPCHandler(bc, nil, nil, nil)

	// Mine the blocks up front so the writer goroutine only appends under the write lock.
	bc.Lock.RLock()
	prev := bc.Chain[len(bc.Chain)-1]
	bc.Lock.RUnlock()
	const appended = 40
	pending := make([]core.Block, 0, appended)
	for i := 0; i < appended; i++ {
		blk := makeTestnetDiff1ForkBlock(t, prev.Index+1, prev.Hash, prev.Timestamp, core.GenesisMiner, "")
		pending = append(pending, blk)
		prev = blk
	}

	// The writer keeps growing and trimming the chain until both readers finish, so their
	// requests overlap with writes to bc.Chain.
	bc.Lock.RLock()
	baseLen := len(bc.Chain)
	bc.Lock.RUnlock()
	stop := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		next := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			bc.Lock.Lock()
			if next < len(pending) {
				bc.Chain = append(bc.Chain, pending[next])
				next++
			} else {
				bc.Chain = bc.Chain[:baseLen]
				next = 0
			}
			bc.InvalidateChainworkCache()
			bc.Lock.Unlock()
		}
	}()

	var wg sync.WaitGroup
	paths := []string{
		"/stats", "/getmininginfo", "/chain?limit=20",
		"/history?address=" + core.GenesisMiner, "/history?format=paged&address=" + core.GenesisMiner,
	}
	statusErrs := make(chan string, len(paths)*appended)
	for _, path := range paths {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			for i := 0; i < appended; i++ {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.RemoteAddr = "127.0.0.1:50000"
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					statusErrs <- path
				}
			}
		}(path)
	}
	wg.Wait()
	close(stop)
	<-writerDone
	close(statusErrs)
	for path := range statusErrs {
		t.Fatalf("%s returned a non-200 status during concurrent chain growth", path)
	}
}
