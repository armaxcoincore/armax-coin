package node

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestHandlePushedBlocks_RejectsDeepForkAndCapsSessionMemory verifies that PUSH_BLOCKS staging
// refuses fork points deeper than MaxReorganizationDepth without penalising the sender, keeps one
// staged session per remote IP regardless of source port, and bounds staged bytes across all
// sessions by evicting the least recently seen sender.
func TestHandlePushedBlocks_RejectsDeepForkAndCapsSessionMemory(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())

	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	defer bc.Close()

	// Local chain longer than MaxReorganizationDepth. Only Index and Hash are read on the staging
	// path, so synthetic blocks keep the test fast; each counts as difficulty-1 work.
	const localLen = core.MaxReorganizationDepth + 80
	bc.Lock.Lock()
	for i := len(bc.Chain); i < localLen; i++ {
		bc.Chain = append(bc.Chain, core.Block{
			Index:    i,
			PrevHash: bc.Chain[i-1].Hash,
			Hash:     fmt.Sprintf("%064x", i),
		})
	}
	bc.InvalidateChainworkCache()
	bc.Lock.Unlock()

	ps := NewPeerServer(getFreePort(t), bc, t.TempDir(), "ARMX-TESTNET-1")
	defer UnregisterPeerServer(ps)

	forkMiner := "armx1forkminer00000000000000000000000000000"
	forkFrom := func(ancestorIndex, n int) []core.Block {
		bc.Lock.RLock()
		prev := bc.Chain[ancestorIndex]
		bc.Lock.RUnlock()
		out := make([]core.Block, 0, n)
		for i := 0; i < n; i++ {
			blk := makeTestnetDiff1ForkBlock(t, prev.Index+1, prev.Hash, prev.Timestamp, forkMiner, "")
			out = append(out, blk)
			prev = blk
		}
		return out
	}
	sessions := func() map[string]*pushBufferSession {
		ps.pushSessionsMu.Lock()
		defer ps.pushSessionsMu.Unlock()
		cp := make(map[string]*pushBufferSession, len(ps.pushSessions))
		for k, v := range ps.pushSessions {
			cp[k] = v
		}
		return cp
	}

	// 1. A lighter fork from far below the reorg window is refused before staging, without ban.
	deepIP := "198.51.100.20"
	ps.handlePushedBlocks(forkFrom(10, 3), deepIP, deepIP+":40001")
	if got := sessions(); len(got) != 0 {
		t.Fatalf("fork deeper than MaxReorganizationDepth was staged: %d session(s)", len(got))
	}
	if score := ps.GetBanScore(deepIP); score != 0 {
		t.Fatalf("deep fork push penalised the sender: ban score %d", score)
	}

	// 2. A shallow lighter fork is staged under the remote IP, and a new push from another source
	// port of the same IP replaces it instead of opening a second session.
	tip := localLen - 1
	shallow := forkFrom(tip-4, 2)
	ipB := "198.51.100.21"
	ps.handlePushedBlocks(shallow, ipB, ipB+":40001")
	got := sessions()
	if sess, ok := got[ipB]; !ok || len(sess.blocks) != 2 || len(got) != 1 {
		t.Fatalf("shallow fork not staged once under %s: %d session(s)", ipB, len(got))
	}
	ps.handlePushedBlocks(forkFrom(tip-3, 1), ipB, ipB+":40002")
	got = sessions()
	if sess, ok := got[ipB]; !ok || len(sess.blocks) != 1 || len(got) != 1 {
		t.Fatalf("second source port of %s did not replace its session: %d session(s)", ipB, len(got))
	}

	// 3. Staged bytes across sessions stay within the global budget: with room for two staged
	// branches, a third sender evicts the least recently seen one.
	branchBytes := 0
	for i := range shallow {
		branchBytes += shallow[i].Size()
	}
	oldCap := maxPushSessionsTotalBytes
	maxPushSessionsTotalBytes = 2*branchBytes + branchBytes/2
	defer func() { maxPushSessionsTotalBytes = oldCap }()

	ps.pushSessionsMu.Lock()
	ps.pushSessions = make(map[string]*pushBufferSession)
	ps.pushSessionsMu.Unlock()

	senders := []string{"198.51.100.31", "198.51.100.32", "198.51.100.33"}
	for _, ip := range senders {
		ps.handlePushedBlocks(shallow, ip, ip+":40001")
		time.Sleep(20 * time.Millisecond) // distinct lastSeen even with coarse clocks
	}
	got = sessions()
	staged := 0
	for _, sess := range got {
		staged += sess.totalBytes
	}
	if staged > maxPushSessionsTotalBytes {
		t.Fatalf("staged %d bytes across sessions, above the %d byte budget", staged, maxPushSessionsTotalBytes)
	}
	if _, ok := got[senders[0]]; ok {
		t.Fatalf("least recently seen session %s survived the byte budget", senders[0])
	}
	for _, ip := range senders[1:] {
		if _, ok := got[ip]; !ok {
			t.Fatalf("recent session %s was evicted", ip)
		}
	}
	for _, ip := range senders {
		if score := ps.GetBanScore(ip); score != 0 {
			t.Fatalf("budget eviction penalised %s: ban score %d", ip, score)
		}
	}
}
