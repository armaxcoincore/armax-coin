package node

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// newTrackedCycleServer returns a running PeerServer with a hand-built cycle whose teardown
// closes doneChan once every registered worker has finished, like StartServer's teardown.
func newTrackedCycleServer(t *testing.T) (*PeerServer, *serverCycle) {
	t.Helper()
	cycle := &serverCycle{
		id:          1,
		quitChan:    make(chan struct{}),
		doneChan:    make(chan struct{}),
		activeConns: make(map[net.Conn]struct{}),
	}
	ps := &PeerServer{Port: "19335", state: ServerStateRunning, activeCycle: cycle}
	go func() {
		<-cycle.quitChan
		cycle.wg.Wait()
		close(cycle.doneChan)
	}()
	return ps, cycle
}

// TestPeerServer_StopWithTimeoutDrainsSyncAndPushWorkers checks that sync, push, prune and
// mempool work launched in the background is registered with the server cycle, so Stop waits
// for it before the chain can be saved and closed; that chain pushes are capped at
// MaxConcurrentChainPushes; and that nothing new starts once shutdown has begun.
func TestPeerServer_StopWithTimeoutDrainsSyncAndPushWorkers(t *testing.T) {
	ps, cycle := newTrackedCycleServer(t)

	release := make(chan struct{})
	started := make(chan struct{})
	if !ps.goTracked(func() {
		close(started)
		<-release
	}) {
		t.Fatal("goTracked refused work on a running server")
	}
	<-started

	// The push cap is enforced before any goroutine starts.
	ps.activeChainPushes.Store(MaxConcurrentChainPushes)
	if ps.launchChainPush("203.0.113.7:19333", 1) {
		t.Fatal("chain push started beyond MaxConcurrentChainPushes")
	}
	ps.activeChainPushes.Store(0)
	// Without a chain pushChainToPeer returns at once; the slot must be released afterwards.
	if !ps.launchChainPush("203.0.113.7:19333", 1) {
		t.Fatal("chain push refused below the cap")
	}
	deadline := time.Now().Add(2 * time.Second)
	for ps.activeChainPushes.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("push slot not released: %d active", ps.activeChainPushes.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}

	if ps.StopWithTimeout(50 * time.Millisecond) {
		t.Fatal("Stop returned while a tracked sync worker was still running")
	}
	select {
	case <-cycle.doneChan:
		t.Fatal("cycle finished before the tracked worker returned")
	default:
	}

	// Shutdown has begun: no new tracked work, push, catch-up sync or mempool round may start.
	ran := make(chan struct{}, 1)
	if ps.goTracked(func() { ran <- struct{}{} }) {
		t.Fatal("goTracked admitted work during shutdown")
	}
	if ps.launchChainPush("203.0.113.8:19333", 1) || ps.activeChainPushes.Load() != 0 {
		t.Fatal("chain push started during shutdown")
	}
	if ps.launchMempoolSync() || ps.mempoolSyncRunning.Load() {
		t.Fatal("mempool sync started during shutdown")
	}
	ps.launchCatchUpSync("203.0.113.9", []string{"203.0.113.9:19333"})

	close(release)
	select {
	case <-cycle.doneChan:
	case <-time.After(2 * time.Second):
		t.Fatal("cycle did not drain after the tracked worker returned")
	}
	select {
	case <-ran:
		t.Fatal("work refused during shutdown ran anyway")
	default:
	}
}

// startSilentPeer listens on loopback and accepts connections without ever answering, like an
// address-book entry whose host swallows traffic. It returns the address and an accept counter.
func startSilentPeer(t *testing.T) (string, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	return ln.Addr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(conns)
	}
}

// TestSyncWorker_UnresponsiveNewPeersDoNotStallBlockSync checks that SyncMempool only queries
// verified peers, so a book of untested silent entries cannot hold the sync worker for 3 s each,
// and that the sync worker hands mempool rounds off instead of running them inline.
func TestSyncWorker_UnresponsiveNewPeersDoNotStallBlockSync(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bc := core.MustNewBlockchain(1)
	defer bc.Close()
	ps := NewPeerServer("19335", bc)
	ps.AllowPrivatePeers = true
	ps.DisableSubnetLimit = true

	var counters []func() int
	for i := 0; i < 5; i++ {
		addr, accepted := startSilentPeer(t)
		counters = append(counters, accepted)
		if err := ps.AddPeer(addr); err != nil || !ps.HasPeer(addr) {
			t.Fatalf("AddPeer(%s): err=%v", addr, err)
		}
	}

	start := time.Now()
	ps.SyncMempool()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("SyncMempool took %v against unverified peers; want them skipped", elapsed)
	}
	for i, accepted := range counters {
		if n := accepted(); n != 0 {
			t.Fatalf("unverified peer %d was contacted %d times", i, n)
		}
	}

	// A mempool round already in flight is not stacked, and launching one never blocks.
	ps.mempoolSyncRunning.Store(true)
	start = time.Now()
	if ps.launchMempoolSync() {
		t.Fatal("second mempool round started while one was running")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("launchMempoolSync blocked for %v", elapsed)
	}
	ps.mempoolSyncRunning.Store(false)
}

// TestIngestPeerAddresses_BatchesDiskPersistence checks that one gossip message writes the peer
// store once however many peers it adds, and that DHT entries are only created for addresses
// AddPeer accepts.
func TestIngestPeerAddresses_BatchesDiskPersistence(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bc := core.MustNewBlockchain(1)
	defer bc.Close()
	ps := NewPeerServer("19335", bc)

	var gossip []string
	for i := 0; i < 10; i++ {
		gossip = append(gossip, fmt.Sprintf("198.51.%d.10:19333", 100+i))
	}
	before := ps.peerStoreWrites.Load()
	ps.ingestPeerAddresses(gossip, "203.0.113.9", false, nil)
	for _, addr := range gossip {
		if !ps.HasPeer(addr) {
			t.Fatalf("gossiped peer %s not added", addr)
		}
	}
	if writes := ps.peerStoreWrites.Load() - before; writes != 1 {
		t.Fatalf("PEERS_LIST with %d new peers wrote the peer store %d times, want 1", len(gossip), writes)
	}

	// A message that adds nothing new does not write at all.
	before = ps.peerStoreWrites.Load()
	ps.ingestPeerAddresses(gossip, "203.0.113.9", false, nil)
	if writes := ps.peerStoreWrites.Load() - before; writes != 0 {
		t.Fatalf("PEERS_LIST of known peers wrote the peer store %d times, want 0", writes)
	}

	// DHT_NODES: with private peers disallowed (the public-network setting), the private address
	// is refused by AddPeer and must not enter the routing table.
	ps.Lock.Lock()
	ps.AllowPrivatePeers = false
	ps.Lock.Unlock()
	before = ps.peerStoreWrites.Load()
	ps.ingestDHTNodes([]DHTNodeInfo{
		{Address: "10.1.2.3:19333"},
		{Address: "203.0.113.20:19333"},
		{Address: "192.0.2.30:19333"},
	}, "203.0.113.9", nil)
	if writes := ps.peerStoreWrites.Load() - before; writes != 1 {
		t.Fatalf("DHT_NODES wrote the peer store %d times, want 1", writes)
	}
	inDHT := make(map[string]bool)
	for _, a := range ps.DHT.GetAllAddresses() {
		inDHT[a] = true
	}
	if inDHT["10.1.2.3:19333"] || ps.HasPeer("10.1.2.3:19333") {
		t.Fatal("private DHT node entered the routing table or address book")
	}
	if !inDHT["203.0.113.20:19333"] || !inDHT["192.0.2.30:19333"] {
		t.Fatalf("accepted DHT nodes missing from the routing table: %v", ps.DHT.GetAllAddresses())
	}
}
