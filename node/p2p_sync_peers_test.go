//go:build testhooks

package node

import (
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// syncTestPeer is a scripted peer with a freely chosen claim and block source.
type syncTestPeer struct {
	height       int
	chainwork    string
	ancestorHash string
	// serve returns the blocks for a range that starts at from, or none for an empty range.
	serve func(from int) []core.Block
	// closeOnEmpty closes the connection instead of answering with an empty range.
	closeOnEmpty bool
	// takesBack makes every second GET_HEIGHT answer report the start of the chain.
	takesBack bool

	mu     sync.Mutex
	seen   map[string]int // messages received, by type
	ranges []int          // first height of every range request
	txs    map[string]int // transactions received, by hash
}

func (sp *syncTestPeer) start(t *testing.T) string {
	t.Helper()
	netID := core.NetworkID()
	sp.seen = make(map[string]int)
	sp.txs = make(map[string]int)
	return startScriptedPeer(t, func(msg rawInboundMessage) *Message {
		sp.mu.Lock()
		defer sp.mu.Unlock()
		sp.seen[msg.Type]++
		switch msg.Type {
		case "GET_HEIGHT":
			hr := HeightResponse{Height: sp.height, LatestHash: strings.Repeat("ab", 32), Chainwork: sp.chainwork}
			if sp.takesBack && sp.seen[msg.Type]%2 == 0 {
				hr.Height, hr.Chainwork = 0, "1"
			}
			return &Message{NetworkID: netID, Type: "HEIGHT_RESPONSE", Payload: hr}
		case "GET_FORKPOINT":
			return &Message{NetworkID: netID, Type: "FORKPOINT_RESPONSE", Payload: ForkpointResponse{AncestorHeight: 0, AncestorHash: sp.ancestorHash}}
		case "GET_BLOCK_RANGE":
			var req BlockRangeRequest
			_ = json.Unmarshal(msg.Payload, &req)
			sp.ranges = append(sp.ranges, req.FromIndex)
			var blocks []core.Block
			if sp.serve != nil {
				blocks = sp.serve(req.FromIndex)
			}
			if len(blocks) == 0 && sp.closeOnEmpty {
				return closeConnection
			}
			return &Message{NetworkID: netID, Type: "BLOCK_RANGE_RESPONSE", Payload: BlockRangeResponse{FromIndex: req.FromIndex, Blocks: blocks}}
		case "NEW_TX":
			var tx core.Transaction
			_ = json.Unmarshal(msg.Payload, &tx)
			sp.txs[tx.HashHex()]++
		}
		return nil
	})
}

func (sp *syncTestPeer) count(msgType string) int {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return sp.seen[msgType]
}

func (sp *syncTestPeer) rangeStarts() []int {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return append([]int(nil), sp.ranges...)
}

// honestSyncPeer serves blocks, which follow genesis, and claims exactly their work.
func honestSyncPeer(genesis core.Block, blocks []core.Block) *syncTestPeer {
	return &syncTestPeer{
		height:       len(blocks),
		chainwork:    core.CalculateChainwork(append([]core.Block{genesis}, blocks...)).String(),
		ancestorHash: genesis.Hash,
		serve: func(from int) []core.Block {
			if from < 1 || from > len(blocks) {
				return nil
			}
			return blocks[from-1:]
		},
	}
}

// falseClaimPeer claims far more work than any test chain has and delivers nothing.
func falseClaimPeer(genesis core.Block, zeros int) *syncTestPeer {
	return &syncTestPeer{height: 5, chainwork: "1" + strings.Repeat("0", zeros), ancestorHash: genesis.Hash}
}

// interrupted limits a peer to one block per range and drops the connection above height last.
func (sp *syncTestPeer) interrupted(last int) *syncTestPeer {
	full := sp.serve
	sp.closeOnEmpty = true
	sp.serve = func(from int) []core.Block {
		if from > last {
			return nil
		}
		return full(from)[:1]
	}
	return sp
}

func newSyncTestNode(t *testing.T) (*PeerServer, *core.Blockchain) {
	t.Helper()
	ps, bc := newMutatedBlockTestServer(t)
	ps.AllowPrivatePeers = true
	ps.RequireTLS = false
	t.Cleanup(ps.Stop)
	return ps, bc
}

// siblingTestBlocks mines a branch that differs from linkedTestBlocks from its first block on.
func siblingTestBlocks(parent core.Block, count int) []core.Block {
	first := minedTestOrphan(parent.Hash, parent.Index+1, core.GenesisMiner, parent.Timestamp+core.TargetBlockTimeSeconds+1, core.DifficultyToTarget(1))
	return append([]core.Block{first}, linkedTestBlocks(first, count-1)...)
}

// endSyncCooldowns lets paused peers be tried again while their failures still count.
func endSyncCooldowns(p *PeerServer) {
	p.syncStateMu.Lock()
	defer p.syncStateMu.Unlock()
	for key, f := range p.syncFailures {
		f.until = time.Now()
		p.syncFailures[key] = f
	}
}

func recordedPeerFailures(p *PeerServer, addr string) int {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
		if info := table[addr]; info != nil {
			return info.Failures
		}
	}
	return -1
}

func TestParsePeerChainwork(t *testing.T) {
	longest := strings.Repeat("9", maxChainworkDigits)
	for in, want := range map[string]string{"1": "1", "0012": "12", longest: longest} {
		got, ok := parsePeerChainwork(in)
		if !ok || got.String() != want {
			t.Errorf("parsePeerChainwork(%q) = %v, %v; want %s", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "-1", "+1", " 1", "1_0", "0x1", "1e9", "١", longest + "0"} {
		if got, ok := parsePeerChainwork(in); ok {
			t.Errorf("parsePeerChainwork(%q) = %v, want it refused", in, got)
		}
	}
}

func TestRequestChainSync_OversizedChainworkRefused(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	peer := falseClaimPeer(bc.GetLatestBlock(), 4*maxChainworkDigits)
	ps.RequestChainSync(peer.start(t))
	if n := len(ps.peerTipClaims); n != 0 {
		t.Errorf("%d claims recorded from an oversized chainwork, want 0", n)
	}
	if n := peer.count("GET_FORKPOINT"); n != 0 {
		t.Errorf("sync continued after an oversized chainwork (%d fork point requests)", n)
	}
}

// TestSyncBestPeer_FalseClaimsDoNotStopSync has two peers with the highest claims that deliver
// nothing. The node must still sync from the honest peer in the same round and must not stay closed
// for mining because of the two claims.
func TestSyncBestPeer_FalseClaimsDoNotStopSync(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	blocks := linkedTestBlocks(genesis, 3)
	falseA, falseB := falseClaimPeer(genesis, 60), falseClaimPeer(genesis, 59)
	ps.SetSeedPeers([]string{falseA.start(t), falseB.start(t), honestSyncPeer(genesis, blocks).start(t)})

	ps.SyncBestPeer()
	if tip := bc.GetLatestBlock(); tip.Hash != blocks[2].Hash {
		t.Fatalf("tip after one round = #%d, want #3 from the honest peer", tip.Index)
	}
	if ps.GetSyncStatus().InitialSyncDone {
		t.Error("initial sync was reported as done while two claims had failed only once")
	}

	// While the two peers are paused, a round does not contact them for blocks.
	before := len(falseA.rangeStarts()) + len(falseB.rangeStarts())
	ps.SyncBestPeer()
	if got := len(falseA.rangeStarts()) + len(falseB.rangeStarts()); got != before {
		t.Errorf("paused peers got %d more range requests", got-before)
	}

	// The second failure refutes the claims. Repeating them does not close the gate again.
	for round := 2; round <= 4; round++ {
		endSyncCooldowns(ps)
		ps.SyncBestPeer()
		if st := ps.GetSyncStatus(); !st.Synced {
			t.Fatalf("round %d: node is not synced although no peer delivers more: %+v", round, st)
		}
	}
	if got := ps.GetBanScore("127.0.0.1"); got != 0 {
		t.Errorf("ban score = %d, want 0", got)
	}
}

// TestSyncBestPeer_OnlyFalseClaimsNeverFinishInitialSync checks the opposite: without any answer
// that is consistent with the local chain the node does not know whether it is synchronized.
func TestSyncBestPeer_OnlyFalseClaimsNeverFinishInitialSync(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	ps.SetSeedPeers([]string{falseClaimPeer(bc.GetLatestBlock(), 60).start(t)})
	for range 3 {
		ps.SyncBestPeer()
		endSyncCooldowns(ps)
	}
	if st := ps.GetSyncStatus(); st.InitialSyncDone || st.Synced {
		t.Errorf("node reported a finished initial sync: %+v", st)
	}
}

// TestSyncBestPeer_RetractedClaimsArePaused has enough peers to fill a round that claim more work
// first and take it back when the sync starts.
func TestSyncBestPeer_RetractedClaimsArePaused(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	blocks := linkedTestBlocks(genesis, 2)
	seeds := []string{honestSyncPeer(genesis, blocks).start(t)}
	for i := range maxSyncCandidatesPerRound {
		peer := falseClaimPeer(genesis, 60+i)
		peer.takesBack = true
		seeds = append(seeds, peer.start(t))
	}
	ps.SetSeedPeers(seeds)
	ps.SyncBestPeer()
	ps.SyncBestPeer()
	if tip := bc.GetLatestBlock(); tip.Hash != blocks[1].Hash {
		t.Errorf("tip after two rounds = #%d, want #2 from the honest peer", tip.Index)
	}
}

// TestSyncFromPeer_FailoverContinuesOnSameBranch loses the first peer in the middle of a batch.
func TestSyncFromPeer_FailoverContinuesOnSameBranch(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	blocks := linkedTestBlocks(genesis, 6)
	alternative := honestSyncPeer(genesis, blocks)
	ps.SetSeedPeers([]string{alternative.start(t)})

	first := honestSyncPeer(genesis, blocks).interrupted(2).start(t)
	if got := ps.syncFromPeer(first); got != syncDelivered {
		t.Errorf("outcome = %d, want %d", got, syncDelivered)
	}
	if tip := bc.GetLatestBlock(); tip.Hash != blocks[5].Hash {
		t.Errorf("tip = #%d, want #6", tip.Index)
	}
	if got := alternative.rangeStarts(); len(got) == 0 || got[0] != 3 {
		t.Errorf("alternative peer was asked from %v, want from #3", got)
	}
}

// TestSyncFromPeer_FailoverPeerOnOtherBranchNotPenalised loses the first peer while the only
// alternative is an honest peer on another branch.
func TestSyncFromPeer_FailoverPeerOnOtherBranchNotPenalised(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	blocks := linkedTestBlocks(genesis, 6)
	alternative := honestSyncPeer(genesis, siblingTestBlocks(genesis, 6))
	altAddr := alternative.start(t)
	ps.SetSeedPeers([]string{altAddr})

	ps.RequestChainSync(honestSyncPeer(genesis, blocks).interrupted(2).start(t))

	if len(alternative.rangeStarts()) == 0 {
		t.Fatal("the alternative peer was not asked")
	}
	if tip := bc.GetLatestBlock(); tip.Hash != blocks[1].Hash {
		t.Errorf("tip = #%d, want #2, the blocks received from the first peer", tip.Index)
	}
	if got := ps.GetBanScore("127.0.0.1"); got != 0 {
		t.Errorf("ban score = %d, want 0", got)
	}
	if got := recordedPeerFailures(ps, altAddr); got != 0 {
		t.Errorf("alternative peer has %d recorded failures, want 0", got)
	}
}

// TestSyncFromPeer_InterruptedForkBatchRestarts loses the first peer before its branch outweighs the
// local one. The alternative peer must be asked again from the fork point.
func TestSyncFromPeer_InterruptedForkBatchRestarts(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	if err := bc.ResolveFork(0, siblingTestBlocks(genesis, 3)); err != nil {
		t.Fatalf("local branch: %v", err)
	}
	blocks := linkedTestBlocks(genesis, 6)
	alternative := honestSyncPeer(genesis, blocks)
	ps.SetSeedPeers([]string{alternative.start(t)})

	ps.RequestChainSync(honestSyncPeer(genesis, blocks).interrupted(2).start(t))

	if tip := bc.GetLatestBlock(); tip.Hash != blocks[5].Hash {
		t.Errorf("tip = #%d, want #6 of the heavier branch", tip.Index)
	}
	if got := alternative.rangeStarts(); len(got) == 0 || got[0] != 1 {
		t.Errorf("alternative peer was asked from %v, want from #1", got)
	}
	if got := ps.GetBanScore("127.0.0.1"); got != 0 {
		t.Errorf("ban score = %d, want 0", got)
	}
}

func TestSyncFromPeer_FailoverAttemptsAreBounded(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	var seeds []string
	var others []*syncTestPeer
	for range maxSyncFailovers + 3 {
		peer := falseClaimPeer(genesis, 10)
		others = append(others, peer)
		seeds = append(seeds, peer.start(t))
	}
	ps.SetSeedPeers(seeds)
	ps.RequestChainSync(falseClaimPeer(genesis, 60).start(t))
	asked := 0
	for _, peer := range others {
		asked += len(peer.rangeStarts())
	}
	if asked != maxSyncFailovers {
		t.Errorf("%d alternative peers were asked, want %d", asked, maxSyncFailovers)
	}
	// They never claimed to have these blocks, so having none is not a failure.
	for _, addr := range seeds {
		if got := recordedPeerFailures(ps, addr); got != 0 {
			t.Errorf("alternative peer %s has %d recorded failures, want 0", addr, got)
		}
	}
}

func TestSyncFromPeer_UnknownAncestorRefused(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	peer := honestSyncPeer(bc.GetLatestBlock(), linkedTestBlocks(bc.GetLatestBlock(), 2))
	peer.ancestorHash = strings.Repeat("cd", 32)
	addr := peer.start(t)
	if got := ps.syncFromPeer(addr); got != syncFailed {
		t.Errorf("outcome = %d, want %d", got, syncFailed)
	}
	if got := peer.rangeStarts(); len(got) != 0 {
		t.Errorf("blocks were requested above an unknown ancestor: %v", got)
	}
	if got := ps.syncFailureCount(addr); got != 1 {
		t.Errorf("recorded sync failures = %d, want 1", got)
	}
}

// TestSyncFromPeer_SlowPeerIsLeft has a peer that answers every request, one block at a time, but
// takes too long for a batch.
func TestSyncFromPeer_SlowPeerIsLeft(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	previous := syncBatchTimeout
	syncBatchTimeout = 150 * time.Millisecond
	t.Cleanup(func() { syncBatchTimeout = previous })

	genesis := bc.GetLatestBlock()
	peer := honestSyncPeer(genesis, linkedTestBlocks(genesis, 40)).interrupted(40)
	oneBlock := peer.serve
	peer.serve = func(from int) []core.Block {
		time.Sleep(50 * time.Millisecond)
		return oneBlock(from)
	}
	addr := peer.start(t)
	if got := ps.syncFromPeer(addr); got != syncDelivered {
		t.Errorf("outcome = %d, want %d", got, syncDelivered)
	}
	if h := bc.GetHeight(); h == 0 || h >= 40 {
		t.Errorf("height = %d, want the blocks received before the time limit", h)
	}
	if !ps.isSyncCoolingDown(addr) {
		t.Error("the slow peer is not paused")
	}
}

// TestSyncFromPeer_OverstatedWorkIsPaused has a peer whose blocks are valid but whose claimed work is
// more than they contain. It must not stay the best peer once its blocks are adopted.
func TestSyncFromPeer_OverstatedWorkIsPaused(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	peer := honestSyncPeer(genesis, linkedTestBlocks(genesis, 3))
	peer.chainwork = "1" + strings.Repeat("0", 60)
	addr := peer.start(t)
	if got := ps.syncFromPeer(addr); got != syncDelivered {
		t.Errorf("outcome = %d, want %d", got, syncDelivered)
	}
	if h := bc.GetHeight(); h != 3 {
		t.Errorf("height = %d, want 3", h)
	}
	if !ps.isSyncCoolingDown(addr) {
		t.Error("a peer that overstated its work is not paused")
	}
}

// TestSyncFromPeer_FailedPeerDoesNotCloseGate checks the sync gate while a sync with a peer that
// failed before is running.
func TestSyncFromPeer_FailedPeerDoesNotCloseGate(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	peer := falseClaimPeer(bc.GetLatestBlock(), 60)
	var during []SyncStatus
	peer.serve = func(int) []core.Block {
		during = append(during, ps.GetSyncStatus())
		return nil
	}
	addr := peer.start(t)
	ps.SetSeedPeers([]string{addr})
	ps.markSyncCaughtUp()

	ps.RequestChainSync(addr)
	ps.RequestChainSync(addr)
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if len(during) != 2 {
		t.Fatalf("peer was asked for blocks %d times, want 2", len(during))
	}
	if during[0].Synced {
		t.Error("the first sync with a peer that claims to be ahead must close the gate")
	}
	if !during[1].Synced {
		t.Errorf("a sync with a peer that failed before closed the gate: %+v", during[1])
	}
}

// TestSyncFromPeer_LowPeerGetsBoundedPush reports a low height. The node must not conclude from one
// such peer that it is synchronized, and must offer its blocks through the bounded push.
func TestSyncFromPeer_LowPeerGetsBoundedPush(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	if err := bc.ResolveFork(0, linkedTestBlocks(genesis, 5)); err != nil {
		t.Fatalf("local chain: %v", err)
	}
	peer := &syncTestPeer{height: 0, chainwork: "1", ancestorHash: genesis.Hash}
	if got := ps.syncFromPeer(peer.start(t)); got != syncNotAhead {
		t.Errorf("outcome = %d, want %d", got, syncNotAhead)
	}
	if ps.GetSyncStatus().InitialSyncDone {
		t.Error("one low peer ended the initial sync")
	}
	deadline := time.Now().Add(5 * time.Second)
	for peer.count(MsgPushBlocks) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := peer.count(MsgPushBlocks); got != 1 {
		t.Errorf("peer received %d pushes, want 1", got)
	}
	if got := peer.count("NEW_BLOCK"); got != 0 {
		t.Errorf("peer received %d single blocks, want 0", got)
	}
}

func TestOutbound_BannedPeerIsNotContacted(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	peer := honestSyncPeer(genesis, linkedTestBlocks(genesis, 2))
	addr := peer.start(t)
	ps.SetSeedPeers([]string{addr})
	query := Message{NetworkID: ps.GetNetworkID(), Type: "GET_HEIGHT"}
	if _, err := ps.QueryPeer(addr, query, 5*time.Second); err != nil {
		t.Fatalf("query before the ban: %v", err)
	}

	ps.AddBanScore("127.0.0.1", 100)
	if _, err := ps.QueryPeer(addr, query, 5*time.Second); !errors.Is(err, errPeerBanned) {
		t.Errorf("query over an open session = %v, want %v", err, errPeerBanned)
	}
	if ps.getExistingOutboundSession(addr) != nil {
		t.Error("the session with a banned peer stayed open")
	}
	if conn, release, err := ps.DialPeer(addr, 5*time.Second); !errors.Is(err, errPeerBanned) {
		t.Errorf("dial = %v, want %v", err, errPeerBanned)
		if err == nil {
			_ = conn.Close()
			release()
		}
	}
	ps.SyncBestPeer()
	ps.RequestChainSync(addr)
	ps.SyncMempool()
	if got := peer.count("GET_HEIGHT") + peer.count("GET_MEMPOOL"); got != 1 {
		t.Errorf("peer received %d queries, want only the one before the ban", got)
	}
	if got := recordedPeerFailures(ps, addr); got != 0 {
		t.Errorf("the ban was recorded as %d connection failures", got)
	}
}

// TestAddOrphanBlock_HistoricalTargetNotPenalised sends blocks without their parent whose target is
// above the network limit. In the ArmaxHash v1 era such blocks can be valid, so the sender is not
// penalised; later they cannot, and a block that misses its own target is junk at any height.
func TestAddOrphanBlock_HistoricalTargetNotPenalised(t *testing.T) {
	ps, _ := newSyncTestNode(t)
	easy := new(big.Int).Lsh(big.NewInt(1), 255)
	parent := strings.Repeat("ab", 32)
	v1Height, v2Height := 521, int(core.GetArmaxHashV2ActivationHeight())
	forged := minedTestOrphan(parent, v1Height, core.GenesisMiner, 0, easy)
	cases := []struct {
		name  string
		block core.Block
		score int
	}{
		{"valid in the v1 era", minedTestOrphan(parent, v1Height, core.GenesisMiner, 0, easy), 0},
		{"after the v1 era", minedTestOrphan(parent, v2Height, core.GenesisMiner, 0, easy), 20},
		{"without work", claimHardestTarget(forged), 20},
	}
	for i, tc := range cases {
		ip := "203.0.113." + strings.Repeat("1", i+1)
		if ps.AddOrphanBlock(tc.block, ip) {
			t.Errorf("%s: block was buffered", tc.name)
		}
		if got := ps.GetBanScore(ip); got != tc.score {
			t.Errorf("%s: ban score = %d, want %d", tc.name, got, tc.score)
		}
	}
}

func TestRankSyncCandidates(t *testing.T) {
	p := &PeerServer{}
	p.noteSyncFailure("203.0.113.9:19334")
	ranked := p.rankSyncCandidates([]syncCandidate{
		{"203.0.113.1:19334", 10, big.NewInt(100)},
		{"203.0.113.2:19334", 12, big.NewInt(300)},
		{"203.0.113.3:19334", 13, big.NewInt(300)},
		{"203.0.113.3:29334", 14, big.NewInt(900)},
		{"203.0.113.9:19334", 99, big.NewInt(9000)},
	})
	want := []string{"203.0.113.3:29334", "203.0.113.2:19334", "203.0.113.1:19334"}
	if len(ranked) != len(want) {
		t.Fatalf("ranked %d candidates, want %d: %+v", len(ranked), len(want), ranked)
	}
	for i := range want {
		if ranked[i].addr != want[i] {
			t.Errorf("position %d = %s, want %s", i, ranked[i].addr, want[i])
		}
	}
}

func TestNoteSyncFailure_CooldownGrowsAndLapses(t *testing.T) {
	p := &PeerServer{}
	const addr = "203.0.113.5:19334"
	want := syncFailureBaseCooldown
	for i := 1; i <= 40; i++ {
		p.noteSyncFailure(addr)
		f := p.syncFailures[peerTipClaimKey(addr)]
		if left := time.Until(f.until); f.count != i || left > want || left < want-5*time.Second {
			t.Fatalf("failure %d: count %d, cooldown %v, want %v", i, f.count, left, want)
		}
		want = min(2*want, syncFailureMaxCooldown)
	}
	p.syncFailures[peerTipClaimKey(addr)] = syncFailure{count: 40, until: time.Now().Add(-syncFailureMaxCooldown - time.Second)}
	if got := p.syncFailureCount(addr); got != 0 {
		t.Errorf("lapsed failures still count: %d", got)
	}
	p.noteSyncFailure(addr)
	if got := p.syncFailureCount(addr); got != 1 {
		t.Errorf("failures after a lapse = %d, want 1", got)
	}
	for i := range 2 * maxPeerTipClaims {
		p.noteSyncFailure(big.NewInt(int64(i)).String())
	}
	if got := len(p.syncFailures); got > maxPeerTipClaims {
		t.Errorf("failure table has %d entries, limit %d", got, maxPeerTipClaims)
	}
}

// TestRebroadcastMempool_CoversWholeMempool has a mempool larger than one rebroadcast round.
func TestRebroadcastMempool_CoversWholeMempool(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	peer := &syncTestPeer{height: 0, chainwork: "1", ancestorHash: bc.GetLatestBlock().Hash}
	ps.SetSeedPeers([]string{peer.start(t)})
	const total = 2*maxRebroadcastTxsPerCycle + 50
	bc.Lock.Lock()
	for i := range total {
		bc.Mempool = append(bc.Mempool, core.Transaction{Sender: core.GenesisMiner, Recipient: core.GenesisMiner, Amount: 1, Nonce: int64(i + 1)})
	}
	bc.Lock.Unlock()

	for round, want := range []int{maxRebroadcastTxsPerCycle, 2 * maxRebroadcastTxsPerCycle, total} {
		ps.RebroadcastMempool()
		got := 0
		for deadline := time.Now().Add(5 * time.Second); got < want && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			peer.mu.Lock()
			got = len(peer.txs)
			peer.mu.Unlock()
		}
		if got != want {
			t.Fatalf("after round %d the peer has %d transactions, want %d", round+1, got, want)
		}
	}
}
