//go:build testhooks

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

const (
	soloTestHeight = 25_000 // Testnet: Armax-ASERT-AW and ArmaxHash v2 are active
	soloTestMiner  = core.TestnetGenesisMiner
)

// fakeDaemon answers like an armcoind of the Testnet whose clock differs from the local one. Its
// target is the Armax-ASERT-AW target of the template's second, as on the real network.
type fakeDaemon struct {
	*httptest.Server
	t           *testing.T
	clockOffset int64 // node clock minus local clock, in seconds
	window      int64 // maxtime minus curtime
	hard        bool  // the target cannot be met
	change      func(tmpl *BlockTemplate, fetch int)

	mu        sync.Mutex
	tip       int
	fetches   int
	submitted []core.Block
	refused   []string
}

func newFakeDaemon(t *testing.T, d *fakeDaemon) *fakeDaemon {
	t.Helper()
	d.t = t
	if d.window == 0 {
		d.window = 15
	}
	d.Server = newDaemonServer(t, d.serve)
	return d
}

func (d *fakeDaemon) prevHash() string { return fmt.Sprintf("%064x", d.tip+1) }

func (d *fakeDaemon) targetAt(ts int64) *big.Int {
	anchor := new(big.Int).Rsh(core.MaxTarget256, 12) // a few thousand hashes
	if d.hard {
		anchor = new(big.Int).Rsh(core.MaxTarget256, 120)
	}
	return core.ComputeASERTFromDrift(anchor, ts%core.ASERT_TAU)
}

func (d *fakeDaemon) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch r.URL.Path {
	case "/getblocktemplate":
		d.fetches++
		now := time.Now().Unix() + d.clockOffset
		tmpl := &BlockTemplate{
			Height:            soloTestHeight,
			PreviousBlockHash: d.prevHash(),
			CurTime:           now,
			MinTime:           now - 100,
			MaxTime:           now + d.window,
			Target:            fmt.Sprintf("%064x", d.targetAt(now)),
			CoinbaseValue:     60 * core.CoinUnit,
			MerkleRoot:        core.CalculateMerkleRoot(nil),
			PoWAlgo:           core.GetCurrentPoWAlgo(soloTestHeight),
		}
		if d.change != nil {
			d.change(tmpl, d.fetches)
		}
		_ = json.NewEncoder(w).Encode(tmpl)
	case "/block/submit":
		var b core.Block
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			d.t.Errorf("submitted body is not a block: %v", err)
		}
		if reason := d.check(&b); reason != "" {
			d.refused = append(d.refused, reason)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(SubmitBlockResponse{Status: "rejected", Message: reason})
			return
		}
		d.submitted = append(d.submitted, b)
		d.tip++
		_ = json.NewEncoder(w).Encode(SubmitBlockResponse{Status: "accepted", Height: b.Index})
	default:
		d.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}
}

// check applies the header rules of the network to a submitted block and returns what is wrong.
func (d *fakeDaemon) check(b *core.Block) string {
	want := d.targetAt(b.Timestamp)
	hash, ok := new(big.Int).SetString(b.Hash, 16)
	switch {
	case b.PrevHash != d.prevHash():
		return "stale tip"
	case b.Target != fmt.Sprintf("%064x", want):
		return "target mismatch"
	case !ok || b.Hash != b.CalculateHash() || hash.Cmp(want) > 0:
		return "invalid proof of work"
	case b.MerkleRoot != b.CalculateMerkleRoot():
		return "merkle root mismatch"
	}
	return ""
}

func (d *fakeDaemon) counts() (fetches, submitted int, refused []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.fetches, len(d.submitted), d.refused
}

// newTestSoloMiner returns a miner with no pause between rounds.
func newTestSoloMiner(daemons ...string) *soloMiner {
	return newSoloMiner(&http.Client{Timeout: 10 * time.Second}, daemons, daemonAuth{}, soloTestMiner, 2, time.Hour, 0)
}

// startSoloMiner runs m. The returned function sends the shutdown signal once, as the operating
// system does, and checks that the miner ends.
func startSoloMiner(t *testing.T, m *soloMiner) (shutdown func()) {
	t.Helper()
	stop := make(chan os.Signal, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.run(stop)
	}()
	var once sync.Once
	shutdown = func() {
		once.Do(func() {
			stop <- os.Interrupt
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Error("the miner did not stop after the shutdown signal")
			}
		})
	}
	t.Cleanup(shutdown)
	return shutdown
}

// waitFor polls cond for up to 20 seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func useTestnet(t *testing.T) {
	t.Helper()
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatal(err)
	}
}

// TestSoloMiner_BlocksMatchTargetWithSkewedLocalClock mines against a daemon whose clock differs
// from the local one. Every block must meet the target of the second in its header.
func TestSoloMiner_BlocksMatchTargetWithSkewedLocalClock(t *testing.T) {
	useTestnet(t)
	for _, tc := range []struct {
		name        string
		clockOffset int64
	}{
		{"local clock 5s ahead", -5},
		{"local clock 30s ahead", -30},
		{"local clock 10m ahead", -600},
		{"clocks equal", 0},
		{"local clock 30s behind", 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newFakeDaemon(t, &fakeDaemon{clockOffset: tc.clockOffset})
			shutdown := startSoloMiner(t, newTestSoloMiner(d.URL))
			waitFor(t, "three blocks", func() bool {
				_, submitted, refused := d.counts()
				return submitted >= 3 || len(refused) > 0
			})
			shutdown()
			if _, _, refused := d.counts(); len(refused) > 0 {
				t.Fatalf("the network refused %d block(s): %v", len(refused), refused)
			}
		})
	}
}

// TestSoloMiner_ExpiredTemplateRestartsWithoutPause uses templates that are valid for one second
// and a pause that would outlast the test.
func TestSoloMiner_ExpiredTemplateRestartsWithoutPause(t *testing.T) {
	useTestnet(t)
	d := newFakeDaemon(t, &fakeDaemon{hard: true, window: 1})
	m := newTestSoloMiner(d.URL)
	m.delay, m.pollEvery = time.Hour, time.Hour
	startSoloMiner(t, m)
	waitFor(t, "a second and a third round", func() bool {
		fetches, _, _ := d.counts()
		return fetches >= 3
	})
}

// TestSoloMiner_WatchTemplate checks when a poll ends the running round.
func TestSoloMiner_WatchTemplate(t *testing.T) {
	useTestnet(t)
	const cooldown = 400 * time.Millisecond
	for _, tc := range []struct {
		name    string
		change  func(tmpl *BlockTemplate, fetch int)
		restart bool
		atOnce  bool
	}{
		{"new tip restarts at once", func(b *BlockTemplate, n int) {
			if n > 1 {
				b.PreviousBlockHash = strings.Repeat("ab", 32)
			}
		}, true, true},
		{"new transactions wait for the cooldown", func(b *BlockTemplate, n int) {
			b.CurTime, b.Target = 1_800_000_000, strings.Repeat("0", 32)+strings.Repeat("f", 32)
			b.MaxTime = b.CurTime + 15
			if n > 1 {
				b.MerkleRoot = strings.Repeat("cd", 32)
			}
		}, true, false},
		{"later time alone does not restart", func(b *BlockTemplate, n int) {
			b.CurTime, b.Target = 1_800_000_000+int64(n), strings.Repeat("0", 32)+strings.Repeat("f", 32)
			b.MaxTime = b.CurTime + 15
		}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newFakeDaemon(t, &fakeDaemon{hard: true, change: tc.change})
			m := newTestSoloMiner(d.URL)
			m.pollEvery, m.refreshAfter = 20*time.Millisecond, cooldown
			tmpl, err := m.fetchTemplate(t.Context(), d.URL)
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			result := make(chan bool, 1)
			go func() { result <- m.watchTemplate(t.Context(), d.URL, tmpl, newRoundClock(tmpl, started)) }()

			select {
			case restart := <-result:
				if !tc.restart || !restart {
					t.Fatalf("watchTemplate = %v after %v", restart, time.Since(started))
				}
				if early := time.Since(started) < cooldown; early != tc.atOnce {
					t.Fatalf("round restarted after %v, cooldown is %v", time.Since(started), cooldown)
				}
			case <-time.After(3 * cooldown):
				if tc.restart {
					t.Fatal("the round was not restarted")
				}
			}
		})
	}
}

func TestTemplateChanged(t *testing.T) {
	base := BlockTemplate{
		Target: "0f", Difficulty: 5, MerkleRoot: "aa", CoinbaseValue: 10, MaxTime: 100, CurTime: 85, MinTime: 80,
		TreasuryActive: true, TreasuryAddress: "x", TreasuryValue: 2,
	}
	for _, tc := range []struct {
		name   string
		change func(*BlockTemplate)
		want   bool
	}{
		{"same template", func(*BlockTemplate) {}, false},
		{"clock moved on", func(b *BlockTemplate) { b.CurTime, b.MinTime, b.MaxTime = 90, 81, 105 }, false},
		{"target", func(b *BlockTemplate) { b.Target = "0e" }, true},
		{"difficulty of a daemon without target", func(b *BlockTemplate) { b.Difficulty = 6 }, true},
		{"transactions", func(b *BlockTemplate) { b.MerkleRoot = "bb" }, true},
		{"reward", func(b *BlockTemplate) { b.CoinbaseValue = 11 }, true},
		{"treasury state", func(b *BlockTemplate) { b.TreasuryActive = false }, true},
		{"treasury address", func(b *BlockTemplate) { b.TreasuryAddress = "y" }, true},
		{"treasury value", func(b *BlockTemplate) { b.TreasuryValue = 3 }, true},
		{"earlier maxtime", func(b *BlockTemplate) { b.MaxTime = 99 }, true},
	} {
		fresh := base
		tc.change(&fresh)
		if got := templateChanged(&base, &fresh); got != tc.want {
			t.Errorf("%s: templateChanged = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRoundClock(t *testing.T) {
	received := time.Now()
	clock := newRoundClock(&BlockTemplate{CurTime: 5_000, MaxTime: 5_015}, received)
	for _, tc := range []struct {
		after       time.Duration
		wantNode    int64
		wantExpired bool
	}{
		{0, 5_000, false},
		{999 * time.Millisecond, 5_000, false},
		{time.Second, 5_001, false},
		{15 * time.Second, 5_015, false},
		{16 * time.Second, 5_016, true},
	} {
		now := received.Add(tc.after)
		if node, expired := clock.nodeTime(now), clock.expired(now); node != tc.wantNode || expired != tc.wantExpired {
			t.Errorf("after %v: node time %d, expired %v; want %d, %v", tc.after, node, expired, tc.wantNode, tc.wantExpired)
		}
	}
	if newRoundClock(&BlockTemplate{CurTime: 5_000}, received).expired(received.Add(time.Hour)) {
		t.Error("a template without maxtime expired")
	}
}

func TestNewCandidateBlock(t *testing.T) {
	useTestnet(t)
	target := core.DifficultyToTarget(3)
	tmpl := &BlockTemplate{
		Height: 77, PreviousBlockHash: strings.Repeat("0a", 32), CurTime: 1_000, MinTime: 900, CoinbaseValue: 48,
		Transactions: []core.Transaction{{Sender: "a", Recipient: "b", Amount: 1}},
	}
	b := newCandidateBlock(tmpl, soloTestMiner, target)
	if b.Index != 77 || b.PrevHash != tmpl.PreviousBlockHash || b.Timestamp != 1_000 || b.GetTarget().Cmp(target) != 0 {
		t.Fatalf("unexpected header: %+v", b)
	}
	if len(b.Transactions) != 2 || b.Transactions[0].Recipient != soloTestMiner || b.Transactions[0].Amount != 48 || b.Transactions[0].Nonce != 77 {
		t.Fatalf("unexpected transactions: %+v", b.Transactions)
	}

	tmpl.MinTime = 1_200
	tmpl.TreasuryActive, tmpl.TreasuryAddress, tmpl.TreasuryValue = true, core.RegtestTreasuryAddress, 12
	b = newCandidateBlock(tmpl, soloTestMiner, target)
	if b.Timestamp != 1_200 {
		t.Fatalf("timestamp = %d, want the later mintime 1200", b.Timestamp)
	}
	if len(b.Transactions) != 3 || b.Transactions[1].Recipient != core.RegtestTreasuryAddress || b.Transactions[1].Amount != 12 ||
		b.Transactions[1].Signature != core.TreasuryRewardSignature || b.MerkleRoot != b.CalculateMerkleRoot() {
		t.Fatalf("the treasury coinbase is not the second transaction: %+v", b.Transactions)
	}
}

// TestSoloMiner_LeavesUnusableDaemon starts with a daemon whose work must not be mined. The miner
// has to move on to the second one and never submit a block to the first.
func TestSoloMiner_LeavesUnusableDaemon(t *testing.T) {
	useTestnet(t)
	for _, tc := range []struct {
		name   string
		change func(w http.ResponseWriter, tmpl *BlockTemplate)
	}{
		{"other network", func(w http.ResponseWriter, _ *BlockTemplate) { w.Header().Set("X-Network-ID", "ARMX-SOAK-1") }},
		{"treasury address of the daemon's choice", func(_ http.ResponseWriter, b *BlockTemplate) {
			b.TreasuryActive, b.TreasuryAddress, b.TreasuryValue = true, soloTestMiner, 12*core.CoinUnit
		}},
		{"other pow algorithm", func(_ http.ResponseWriter, b *BlockTemplate) { b.PoWAlgo = "sha256d" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			good := newFakeDaemon(t, &fakeDaemon{})
			bad := newDaemonServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/getblocktemplate" {
					t.Errorf("the unusable daemon received %s %s", r.Method, r.URL.Path)
				}
				now := time.Now().Unix()
				tmpl := &BlockTemplate{
					Height: soloTestHeight, PreviousBlockHash: strings.Repeat("0a", 32), CurTime: now, MaxTime: now + 15,
					Target: strings.Repeat("f", 64), CoinbaseValue: 60 * core.CoinUnit,
				}
				tc.change(w, tmpl)
				_ = json.NewEncoder(w).Encode(tmpl)
			})
			startSoloMiner(t, newTestSoloMiner(bad.URL, good.URL))
			waitFor(t, "a block for the second daemon", func() bool {
				_, submitted, _ := good.counts()
				return submitted > 0
			})
		})
	}
}

// TestSoloMiner_OneSignalStopsEveryState sends the single shutdown signal in each state the loop
// can be in, with the hashrate reporter and the template poller busy.
func TestSoloMiner_OneSignalStopsEveryState(t *testing.T) {
	useTestnet(t)
	hard := func(d *fakeDaemon) string { d.hard = true; return newFakeDaemon(t, d).URL }
	syncing := newDaemonServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "syncing", http.StatusServiceUnavailable)
	})
	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()

	for _, tc := range []struct{ name, daemon string }{
		{"mining", hard(&fakeDaemon{})},
		{"daemon syncing", syncing.URL},
		{"daemon unreachable", unreachable.URL},
		{"timestamp too far ahead", hard(&fakeDaemon{change: func(b *BlockTemplate, _ int) {
			b.CurTime = time.Now().Unix() + 3_600
			b.MinTime, b.MaxTime = b.CurTime, b.CurTime
		}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestSoloMiner(tc.daemon)
			m.statsInterval, m.pollEvery = time.Millisecond, time.Millisecond
			shutdown := startSoloMiner(t, m)
			time.Sleep(150 * time.Millisecond)
			shutdown()
		})
	}
}

// TestSoloMiner_KeepsBlockFoundDuringShutdown sends the shutdown signal before the round starts and
// accepts every hash, so that the end of the round and the solution always coincide.
func TestSoloMiner_KeepsBlockFoundDuringShutdown(t *testing.T) {
	useTestnet(t)
	d := newFakeDaemon(t, &fakeDaemon{})
	m := newTestSoloMiner(d.URL)
	tmpl, err := m.fetchTemplate(t.Context(), d.URL)
	if err != nil {
		t.Fatal(err)
	}
	candidate := newCandidateBlock(tmpl, soloTestMiner, core.MaxTarget256)
	for i := 0; i < 50; i++ {
		stop := make(chan os.Signal, 1)
		stop <- os.Interrupt
		result := m.mineRound(stop, d.URL, tmpl, candidate, core.MaxTarget256, newRoundClock(tmpl, time.Now()))
		if result.solved == nil {
			t.Fatalf("round %d lost the solved block: %+v", i, result)
		}
	}
}

// TestSoloMiner_HashCandidateTimestamp checks the header time while a round runs. It is fixed under
// Armax-ASERT-AW; below its activation height it follows the node clock, but not into the future.
func TestSoloMiner_HashCandidateTimestamp(t *testing.T) {
	useTestnet(t)
	const belowASERT = 3_000
	m := newTestSoloMiner("http://127.0.0.1:1")
	now := time.Now()
	for _, tc := range []struct {
		name     string
		height   int
		curTime  int64
		minAhead int64 // smallest and largest allowed change of the header time
		maxAhead int64
	}{
		{"fixed under ASERT", soloTestHeight, now.Unix() - 50, 0, 0},
		{"follows the node clock below ASERT", belowASERT, now.Unix() - 50, 50, 80},
		{"stays at a tip from the future", belowASERT, now.Unix() + 500, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := &BlockTemplate{Height: tc.height, PreviousBlockHash: strings.Repeat("0a", 32), CurTime: tc.curTime, CoinbaseValue: 1}
			clock := newRoundClock(tmpl, now.Add(-50*time.Second))
			hash := func(target *big.Int, limit time.Duration) (core.Block, bool) {
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				b := newCandidateBlock(tmpl, soloTestMiner, target)
				targetBytes, _ := bigIntToTargetBytes32(target)
				solved, err := m.hashCandidate(ctx, 0, &b, &targetBytes, clock)
				if err != nil {
					t.Fatal(err)
				}
				return b, solved
			}

			b, _ := hash(big.NewInt(1), 200*time.Millisecond)
			if ahead := b.Timestamp - tc.curTime; ahead < tc.minAhead || ahead > tc.maxAhead {
				t.Errorf("header time moved by %ds, want %d to %d", ahead, tc.minAhead, tc.maxAhead)
			}
			// About 65,000 hashes, so nearly always found after the time was updated.
			b, solved := hash(new(big.Int).Rsh(core.MaxTarget256, 16), 20*time.Second)
			if !solved || b.Hash != b.CalculateHash() {
				t.Errorf("solved = %v, hash %s does not belong to the header", solved, b.Hash)
			}
		})
	}
}
