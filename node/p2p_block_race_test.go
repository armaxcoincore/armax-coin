//go:build testhooks

package node

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestProcessIncomingBlock_ConcurrentCopiesOfValidBlock delivers each new block from several peers
// at once, as relays and pushes. One copy is accepted and no sender is penalised.
func TestProcessIncomingBlock_ConcurrentCopiesOfValidBlock(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	miner := newTestAccount(t, "miner").Address

	const rounds, relayers, pushers = 15, 3, 2
	for round := 1; round <= rounds; round++ {
		b := mineNextTestBlock(t, bc, miner)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < relayers+pushers; i++ {
			ip := fmt.Sprintf("198.51.100.%d", 70+i)
			// Each peer's message is decoded into its own block, so copies share no transactions.
			received := b
			received.Transactions = append([]core.Transaction(nil), b.Transactions...)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if i < relayers {
					ps.ProcessIncomingBlock(received, ip, ip+":19334")
				} else {
					ps.handlePushedBlocks([]core.Block{received}, ip, ip+":19334")
				}
			}()
		}
		close(start)
		wg.Wait()

		if got := bc.GetLatestBlock().Hash; got != b.Hash {
			t.Fatalf("round %d: tip %s, want %s", round, got, b.Hash)
		}
		if ps.isBlockNegativeCached(b.Hash) {
			t.Fatalf("round %d: accepted block was cached as invalid", round)
		}
		for i := 0; i < relayers+pushers; i++ {
			ip := fmt.Sprintf("198.51.100.%d", 70+i)
			if score := ps.GetBanScore(ip); score != 0 {
				t.Fatalf("round %d: sender %d of a valid block got ban score %d", round, i, score)
			}
		}
	}
	ps.seenLock.Lock()
	defer ps.seenLock.Unlock()
	if n := len(ps.inFlightBlks); n != 0 {
		t.Fatalf("%d block claims were not released", n)
	}
}

// TestHandleIncomingBlockRejection_TipMovedIsNotPenalised covers a block that reaches the chain
// through another path while its relayed copy is being validated.
func TestHandleIncomingBlockRejection_TipMovedIsNotPenalised(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	b := mineNextTestBlock(t, bc, newTestAccount(t, "miner").Address)
	const senderIP = "198.51.100.81"

	if ok, err := bc.ValidateAndAddBlockWithError(b); !ok {
		t.Fatalf("valid block rejected: %v", err)
	}
	ps.handleIncomingBlockRejection(senderIP, &b, b.Hash, errors.New("non-sequential index"))
	if score := ps.GetBanScore(senderIP); score != 0 || ps.isBlockNegativeCached(b.Hash) {
		t.Fatalf("lost race was penalised: ban score %d, cached as invalid %v", score, ps.isBlockNegativeCached(b.Hash))
	}

	// The same failure on an unchanged tip is the block's own fault.
	next := mineNextTestBlock(t, bc, newTestAccount(t, "miner").Address)
	ps.handleIncomingBlockRejection(senderIP, &next, next.Hash, errors.New("invalid transaction"))
	if score := ps.GetBanScore(senderIP); score != 20 || !ps.isBlockNegativeCached(next.Hash) {
		t.Fatalf("invalid block: ban score %d, cached as invalid %v, want 20 and true", score, ps.isBlockNegativeCached(next.Hash))
	}
}

func TestProcessIncomingBlock_SeenBlockIgnoresNegativeCache(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	b := mineNextTestBlock(t, bc, newTestAccount(t, "miner").Address)
	const senderIP = "198.51.100.82"
	ps.markBlockSeen(b.Hash)
	ps.markBlockNegative(b.Hash)
	if ps.ProcessIncomingBlock(b, senderIP, senderIP+":19334") {
		t.Fatal("seen block was processed again")
	}
	if score := ps.GetBanScore(senderIP); score != 0 {
		t.Fatalf("relayer of a held block got ban score %d", score)
	}
}

// TestProcessIncomingBlock_WaitsForCopyInFlight checks that a second copy is evaluated once the
// first one is finished, rather than being dropped: the first may have been an altered copy.
func TestProcessIncomingBlock_WaitsForCopyInFlight(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	b := mineNextTestBlock(t, bc, newTestAccount(t, "miner").Address)
	const senderIP = "198.51.100.83"

	release := ps.claimBlock(b.Hash)
	result := make(chan bool, 1)
	go func() { result <- ps.ProcessIncomingBlock(b, senderIP, senderIP+":19334") }()
	select {
	case <-result:
		release()
		t.Fatal("copy was processed while another one was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("valid block was dropped after the first copy finished")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("waiting copy was never processed")
	}
}

// TestProcessIncomingBlock_AlteredCopyWithInvalidTimestamp checks that a header whose timestamp
// breaks the limits is not taken for the header of a real block, so its altered copy is penalised.
func TestProcessIncomingBlock_AlteredCopyWithInvalidTimestamp(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	valid := mineNextTestBlock(t, bc, newTestAccount(t, "miner").Address)
	genesis := bc.GetLatestBlock()
	tooFar := time.Now().Unix() + core.MaxFutureTimestampSeconds(valid.Index) + 3600

	for i, tc := range []struct {
		name         string
		timestamp    int64
		extends      bool
		wantScore    int
		wantNegative bool
	}{
		{"valid timestamp", valid.Timestamp, true, 0, false},
		{"not after the median time past", genesis.Timestamp, false, 20, true},
		// The block may become valid later, so its hash is not remembered as invalid.
		{"too far in the future", tooFar, false, 20, false},
	} {
		b := valid
		b.Timestamp = tc.timestamp
		b = remine(b)
		if got := bc.HeaderExtendsTipWithWork(&b, b.Hash); got != tc.extends {
			t.Fatalf("%s: HeaderExtendsTipWithWork = %v, want %v", tc.name, got, tc.extends)
		}
		b.Difficulty++ // not committed to by the header hash
		ip := fmt.Sprintf("198.51.100.%d", 90+i)
		if ps.ProcessIncomingBlock(b, ip, ip+":19334") {
			t.Fatalf("%s: altered copy was accepted", tc.name)
		}
		if score := ps.GetBanScore(ip); score != tc.wantScore {
			t.Fatalf("%s: ban score %d, want %d", tc.name, score, tc.wantScore)
		}
		if got := ps.isBlockNegativeCached(b.Hash); got != tc.wantNegative {
			t.Fatalf("%s: cached as invalid = %v, want %v", tc.name, got, tc.wantNegative)
		}
	}
}

func TestAddOrphanBlock_KnownParentRequiresNextIndex(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	genesis := bc.GetLatestBlock()
	target := core.DifficultyToTarget(1)
	const senderIP = "198.51.100.84"

	wrong := minedTestOrphan(genesis.Hash, genesis.Index+5, core.GenesisMiner, 0, target)
	if ps.AddOrphanBlock(wrong, senderIP) || ps.HasOrphanBlock(wrong.Hash) {
		t.Fatal("orphan whose height does not follow its known parent was buffered")
	}
	if score := ps.GetBanScore(senderIP); score != 20 {
		t.Fatalf("ban score %d, want 20", score)
	}
	next := minedTestOrphan(genesis.Hash, genesis.Index+1, core.GenesisMiner, 0, target)
	if !ps.AddOrphanBlock(next, senderIP) {
		t.Fatal("block at the height following its known parent was rejected")
	}
}

func TestOrphanBlocks_ExpiryFreesPeerQuota(t *testing.T) {
	ps, _ := newMutatedBlockTestServer(t)
	target := core.DifficultyToTarget(1)
	const senderIP = "198.51.100.85"
	orphan := func(i int) core.Block {
		return minedTestOrphan(strings.Repeat("ab", 32), 100+i, core.GenesisMiner, 1000, target)
	}
	age := func(d time.Duration) {
		ps.orphanLock.Lock()
		defer ps.orphanLock.Unlock()
		for _, entry := range ps.orphanBlocks {
			entry.AddedAt = time.Now().Add(-d)
		}
	}

	first := orphan(0)
	for i := 0; i < MaxOrphanBlocksPerPeer; i++ {
		if !ps.AddOrphanBlock(orphan(i), senderIP) {
			t.Fatalf("orphan %d was rejected below the per-peer limit", i)
		}
	}
	extra := orphan(MaxOrphanBlocksPerPeer)
	if ps.AddOrphanBlock(extra, senderIP) {
		t.Fatal("orphan above the per-peer limit was buffered")
	}
	age(OrphanBlockExpiry + time.Second)
	if ps.HasOrphanBlock(first.Hash) {
		t.Fatal("expired orphan is still reported as buffered")
	}
	if !ps.AddOrphanBlock(extra, senderIP) {
		t.Fatal("expired orphans still hold the sender's quota")
	}

	age(OrphanBlockExpiry + time.Second)
	ps.pruneStaleRuntimeMaps()
	ps.orphanLock.Lock()
	defer ps.orphanLock.Unlock()
	if n := len(ps.orphanBlocks); n != 0 {
		t.Fatalf("%d expired orphans survived the periodic cleanup", n)
	}
}

func TestOrphanBlocks_FairEviction(t *testing.T) {
	ps, _ := newMutatedBlockTestServer(t)
	now := time.Now()
	ps.orphanLock.Lock()
	// The low-volume peer's block is the oldest of all, but must survive.
	ps.orphanBlocks["quiet"] = &orphanBlockEntry{PeerIP: "203.0.113.1", AddedAt: now.Add(-5 * time.Minute)}
	for i := 1; i < MaxOrphanBlocks; i++ {
		ps.orphanBlocks[fmt.Sprintf("busy-%03d", i)] = &orphanBlockEntry{
			PeerIP:  "203.0.113.2",
			AddedAt: now.Add(-4*time.Minute + time.Duration(i)*time.Second),
		}
	}
	ps.orphanLock.Unlock()

	fresh := minedTestOrphan(strings.Repeat("ab", 32), 100, core.GenesisMiner, 1000, core.DifficultyToTarget(1))
	if !ps.AddOrphanBlock(fresh, "203.0.113.3") {
		t.Fatal("orphan was rejected at the global limit")
	}
	ps.orphanLock.Lock()
	n := len(ps.orphanBlocks)
	ps.orphanLock.Unlock()
	if n != MaxOrphanBlocks {
		t.Fatalf("buffer holds %d orphans, want %d", n, MaxOrphanBlocks)
	}
	if !ps.HasOrphanBlock("quiet") || !ps.HasOrphanBlock(fresh.Hash) {
		t.Fatal("orphan of a low-volume peer was evicted")
	}
	if ps.HasOrphanBlock("busy-001") {
		t.Fatal("oldest orphan of the peer holding the most was not evicted")
	}
}

func TestDialablePeersOnHost(t *testing.T) {
	ps, _ := newMutatedBlockTestServer(t)
	ps.Lock.Lock()
	ps.dialablePeers = []string{
		"[2001:db8::1]:19334", "[2001:db8::1]:19444", "[2001:db8::11]:19334",
		"203.0.113.1:19334", "203.0.113.11:19334",
	}
	ps.Lock.Unlock()
	for host, want := range map[string]int{
		"2001:db8::1": 2, "2001:db8::11": 1, "2001:db8::2": 0, "203.0.113.1": 1, "203.0.113.2": 0,
	} {
		if got := ps.dialablePeersOnHost(host); len(got) != want {
			t.Fatalf("%s: matched %v, want %d peers", host, got, want)
		}
	}
}

// TestProcessIncomingBlock_IPv6CatchUpDialsKnownPeer checks that the catch-up sync for an orphan
// from an IPv6 sender uses the port the peer is known by, not this node's own port.
func TestProcessIncomingBlock_IPv6CatchUpDialsKnownPeer(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is not available: %v", err)
	}
	defer ln.Close()
	dialed := make(chan struct{}, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
			select {
			case dialed <- struct{}{}:
			default:
			}
		}
	}()

	ps, _ := newMutatedBlockTestServer(t)
	ps.AllowPrivatePeers = true
	ps.Lock.Lock()
	ps.dialablePeers = []string{ln.Addr().String()}
	ps.Lock.Unlock()

	orphan := minedTestOrphan(strings.Repeat("ab", 32), 100, core.GenesisMiner, 1000, core.DifficultyToTarget(1))
	if !ps.ProcessIncomingBlock(orphan, "::1", "[::1]:50000") {
		t.Fatal("orphan was rejected")
	}
	select {
	case <-dialed:
	case <-time.After(15 * time.Second):
		t.Fatal("catch-up sync did not dial the known IPv6 peer")
	}
}
