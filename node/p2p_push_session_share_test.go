//go:build testhooks

package node

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// newPushSessionServer returns an unstarted server on a synthetic local chain of localLen blocks and
// a function that builds a fork of n blocks on top of local block ancestor. Pushed forks are lighter
// than the local chain, so they are staged and not applied.
func newPushSessionServer(t *testing.T, localLen int) (*PeerServer, func(ancestor, n int) []core.Block) {
	t.Helper()
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	bc.Lock.Lock()
	for i := len(bc.Chain); i < localLen; i++ {
		bc.Chain = append(bc.Chain, core.Block{Index: i, PrevHash: bc.Chain[i-1].Hash, Hash: fmt.Sprintf("%064x", i)})
	}
	bc.InvalidateChainworkCache()
	bc.Lock.Unlock()
	ps := NewPeerServer(getFreePort(t), bc, t.TempDir(), "ARMX-TESTNET-1")
	t.Cleanup(func() { UnregisterPeerServer(ps) })

	return ps, func(ancestor, n int) []core.Block {
		t.Helper()
		bc.Lock.RLock()
		prev := bc.Chain[ancestor]
		bc.Lock.RUnlock()
		out := make([]core.Block, 0, n)
		for i := 0; i < n; i++ {
			prev = makeTestnetDiff1ForkBlock(t, prev.Index+1, prev.Hash, prev.Timestamp, "armx1forkminer00000000000000000000000000000", "")
			out = append(out, prev)
		}
		return out
	}
}

// stagedPushSizes returns the staged bytes of every push session by its key.
func stagedPushSizes(ps *PeerServer) map[string]int {
	ps.pushSessionsMu.Lock()
	defer ps.pushSessionsMu.Unlock()
	sizes := make(map[string]int, len(ps.pushSessions))
	for key, sess := range ps.pushSessions {
		sizes[key] = sess.totalBytes
	}
	return sizes
}

// TestStagePushSession_LargeSendersDoNotCrowdOutSmallOnes verifies that the byte budget is shared
// fairly: when it is full, room is made by dropping the largest session, never a smaller one than
// the session that asks for room.
func TestStagePushSession_LargeSendersDoNotCrowdOutSmallOnes(t *testing.T) {
	ps, _ := newPushSessionServer(t, 1)
	const mib = 1 << 20
	stage := func(ip string, size int) {
		now := time.Now()
		ps.stagePushSession(ip, &pushBufferSession{totalBytes: size, lastSeen: now, startedAt: now})
	}

	stage("198.51.100.1", 4*mib) // small and least recently seen
	stage("198.51.100.2", 30*mib)
	stage("198.51.100.3", 30*mib)
	stage("198.51.100.2", 32*mib) // over the budget, and now the largest: refused
	if got := stagedPushSizes(ps); got["198.51.100.1"] != 4*mib || got["198.51.100.3"] != 30*mib || len(got) != 2 {
		t.Fatalf("a growing large session changed the others: %v", got)
	}

	stage("198.51.100.2", 30*mib)
	stage("198.51.100.4", 10*mib) // needs room: one of the 30 MiB sessions goes
	got := stagedPushSizes(ps)
	if got["198.51.100.1"] != 4*mib || got["198.51.100.4"] != 10*mib || len(got) != 3 {
		t.Fatalf("a small sender did not get room from the largest session: %v", got)
	}
	total := 0
	for _, size := range got {
		total += size
	}
	if total > maxPushSessionsTotalBytes {
		t.Fatalf("%d staged bytes exceed the budget", total)
	}
}

// TestPushSession_EndsAtMaximumAge verifies that a sender cannot keep a staged session alive forever
// by adding a block from time to time, and that its age counts from the first chunk.
func TestPushSession_EndsAtMaximumAge(t *testing.T) {
	ps, fork := newPushSessionServer(t, 60)
	const ip = "198.51.100.20"
	branch := fork(40, 3)
	ps.handlePushedBlocks(branch[:1], ip, ip+":40001")

	age := func(by time.Duration) {
		t.Helper()
		ps.pushSessionsMu.Lock()
		defer ps.pushSessionsMu.Unlock()
		sess := ps.pushSessions[ip]
		if sess == nil {
			t.Fatal("no staged session")
		}
		sess.startedAt = sess.startedAt.Add(-by)
	}
	age(pushSessionMaxAge - time.Minute)
	ps.handlePushedBlocks(branch[1:2], ip, ip+":40001")
	ps.pushSessionsMu.Lock()
	blocks := len(ps.pushSessions[ip].blocks)
	ps.pushSessionsMu.Unlock()
	if blocks != 2 {
		t.Fatalf("a session within its maximum age holds %d blocks, want 2", blocks)
	}
	age(time.Minute + time.Second)
	ps.handlePushedBlocks(branch[2:], ip, ip+":40001")
	if got := stagedPushSizes(ps); len(got) != 0 {
		t.Fatalf("a session beyond its maximum age was extended: %v", got)
	}
	if score := ps.GetBanScore(ip); score != 0 {
		t.Fatalf("an expired session penalised its sender: ban score %d", score)
	}
}

// TestPushSession_OnePerIPv6Prefix verifies that addresses of one IPv6 /64 share a single session.
func TestPushSession_OnePerIPv6Prefix(t *testing.T) {
	ps, fork := newPushSessionServer(t, 60)
	branch := fork(40, 2)
	for i := 1; i <= 3; i++ {
		ip := fmt.Sprintf("2001:db8:1:2::%x", i)
		ps.handlePushedBlocks(branch, ip, "["+ip+"]:40001")
	}
	if got := stagedPushSizes(ps); len(got) != 1 {
		t.Fatalf("one /64 staged %d sessions, want 1", len(got))
	}
}

// TestHandlePushedBlocks_RefusesRunBelowReorgWindowUnhashed verifies that a run that ends below the
// reorganization window is dropped before its headers are hashed and without a penalty. The invalid
// proof of work shows the order: hashing it would raise the ban score.
func TestHandlePushedBlocks_RefusesRunBelowReorgWindowUnhashed(t *testing.T) {
	const localLen = core.MaxReorganizationDepth + 80
	ps, fork := newPushSessionServer(t, localLen)
	breakPoW := func(blocks []core.Block) []core.Block {
		blocks[len(blocks)-1].Hash = fmt.Sprintf("%064x", 1<<40)
		return blocks
	}

	const oldIP = "198.51.100.30"
	ps.handlePushedBlocks(breakPoW(fork(10, 2)), oldIP, oldIP+":40001")
	if score := ps.GetBanScore(oldIP); score != 0 {
		t.Fatalf("a run below the window was examined: ban score %d", score)
	}
	const recentIP = "198.51.100.31"
	ps.handlePushedBlocks(breakPoW(fork(localLen-10, 2)), recentIP, recentIP+":40001")
	if score := ps.GetBanScore(recentIP); score == 0 {
		t.Fatal("a recent run without valid proof of work was not penalised")
	}
}
