package node

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// runWithQueuedChainWriter calls lookup repeatedly while another goroutine keeps queueing for
// bc.Lock's write lock, as ResolveFork does during sync. It fails if the lookups stop making
// progress. On failure the chain stays wedged, so the caller must not close it.
func runWithQueuedChainWriter(t *testing.T, bc *core.Blockchain, rounds int, lookup func(i int)) {
	t.Helper()
	stop := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			bc.Lock.Lock()
			//lint:ignore SA2001 the writer only needs to queue for the lock like ResolveFork
			bc.Lock.Unlock()
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < rounds; i++ {
			lookup(i)
		}
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("lookup under Blockchain.Lock.RLock deadlocked with a writer queued on the lock")
	}
	close(stop)
	<-writerDone
}

// TestPeerServer_ChainLookupsUnderReadLockSurviveQueuedWriter covers the two P2P paths that look
// up a block hash while already holding Blockchain.Lock.RLock: orphan admission and the
// GET_FORKPOINT locator scan. A lookup that re-acquires RLock deadlocks as soon as a writer
// queues between the two RLocks. The hashes are well-formed but unknown, so each lookup misses
// the store and reaches the in-memory scan.
func TestPeerServer_ChainLookupsUnderReadLockSurviveQueuedWriter(t *testing.T) {
	t.Setenv("ARMX_ALLOW_PRIVATE_PEERS", "1")
	unknownHash := strings.Repeat("cd", 32)
	const rounds = 2000

	t.Run("orphan block parent lookup", func(t *testing.T) {
		t.Setenv("ARMX_DATA_DIR", t.TempDir())
		bc := core.NewBlockchain(1)
		ps := NewPeerServer(getFreePort(t), bc)

		target := core.DifficultyToTarget(1)
		orphan := *core.NewBlock([]core.Transaction{}, unknownHash, 100, core.GenesisMiner, target)
		for {
			orphan.Hash = orphan.CalculateHash()
			if core.HashMeetsTarget(orphan.Hash, target) {
				break
			}
			orphan.Nonce++
		}
		runWithQueuedChainWriter(t, bc, rounds, func(int) {
			ps.AddOrphanBlock(orphan, "198.51.100.20")
		})
		if !ps.HasOrphanBlock(orphan.Hash) {
			t.Error("valid orphan block was not admitted")
		}
		bc.Close()
	})

	t.Run("GET_FORKPOINT locator lookup", func(t *testing.T) {
		t.Setenv("ARMX_DATA_DIR", t.TempDir())
		bc := core.NewBlockchain(1)
		ps := NewPeerServer(getFreePort(t), bc)

		frame, err := json.Marshal(Message{
			NetworkID: ps.GetNetworkID(),
			Type:      "GET_FORKPOINT",
			Payload:   ForkpointRequest{Locators: []string{unknownHash, bc.GetLatestBlock().Hash}},
		})
		if err != nil {
			t.Fatal(err)
		}
		srv, cli := net.Pipe()
		defer cli.Close()
		defer srv.Close()
		responses := make(chan int, rounds)
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := cli.Read(buf)
				if err != nil {
					return
				}
				if strings.Contains(string(buf[:n]), "FORKPOINT_RESPONSE") {
					responses <- n
				}
			}
		}()

		runWithQueuedChainWriter(t, bc, rounds, func(i int) {
			// GET_FORKPOINT is rate limited per IP, so each round uses its own source address.
			ip := fmt.Sprintf("10.%d.%d.%d", 1+i/65536, (i/256)%256, i%256)
			sess := inboundConnSession{
				conn:                  srv,
				remoteIP:              ip,
				remoteAddr:            ip + ":1234",
				readTimeout:           InboundHandshakeTimeout,
				deadline:              time.Now().Add(time.Minute),
				connMempoolLastRefill: time.Now(),
			}
			ps.processInboundFrame(&sess, frame, nil)
		})
		if len(responses) == 0 {
			t.Error("no GET_FORKPOINT request reached the locator handler")
		}
		bc.Close()
	})
}
