//go:build testhooks

package node

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// newMutatedBlockTestServer returns a peer server on a fresh chain whose expected target is
// fixed at difficulty 1, so tests can mine valid successors quickly.
func newMutatedBlockTestServer(t *testing.T) (*PeerServer, *core.Blockchain) {
	t.Helper()
	core.LockNetworkForTesting(t)
	core.SetTargetOverrideForTesting(core.DifficultyToTarget(1))
	t.Setenv("ARMX_ALLOW_PRIVATE_PEERS", "1")

	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "mutated_block.db"))
	if err != nil {
		t.Fatalf("NewBlockchainWithStoragePath failed: %v", err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	return NewPeerServer(getFreePort(t), bc, t.TempDir()), bc
}

// mineNextTestBlock mines a valid coinbase-only successor of bc's tip at the expected target.
func mineNextTestBlock(t *testing.T, bc *core.Blockchain, miner string) core.Block {
	t.Helper()
	prev := bc.GetLatestBlock()
	height := prev.Index + 1
	timestamp := prev.Timestamp + core.TargetBlockTimeSeconds
	bc.Lock.RLock()
	target := core.CalculateExpectedTargetForCandidate(bc.Chain, height, timestamp)
	bc.Lock.RUnlock()

	coinbase := core.Transaction{
		Sender:    "SYSTEM",
		Recipient: miner,
		Amount:    bc.GetBlockReward(height),
		Nonce:     int64(height),
		Signature: "REWARD_SIG",
	}
	b := *core.NewBlock([]core.Transaction{coinbase}, prev.Hash, height, miner, target)
	b.Timestamp = timestamp
	for {
		b.Hash = b.CalculateHash()
		if core.HashMeetsTarget(b.Hash, target) {
			return b
		}
		b.Nonce++
	}
}

func TestProcessIncomingBlock_MutatedBodyDoesNotPoisonValidHash(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)

	miner := newTestAccount(t, "miner").Address
	valid := mineNextTestBlock(t, bc, miner)

	mutations := []struct {
		name   string
		mutate func(b *core.Block)
	}{
		{"hash field", func(b *core.Block) { b.Hash = strings.Repeat("0", 64) }},
		{"transactions removed", func(b *core.Block) { b.Transactions = nil }},
		{"coinbase amount changed", func(b *core.Block) { b.Transactions[0].Amount++ }},
		{"difficulty field", func(b *core.Block) { b.Difficulty++ }},
		{"coinbase duplicated", func(b *core.Block) { b.Transactions = append(b.Transactions, b.Transactions[0]) }},
	}

	const senderIP = "198.51.100.41"
	for _, m := range mutations {
		altered := valid
		altered.Transactions = append([]core.Transaction(nil), valid.Transactions...)
		m.mutate(&altered)

		if ps.ProcessIncomingBlock(altered, senderIP, senderIP+":19334") {
			t.Fatalf("%s: altered copy was accepted", m.name)
		}
		if ps.isBlockNegativeCached(valid.Hash) {
			t.Fatalf("%s: altered copy cached the valid block hash as invalid", m.name)
		}
		if score := ps.GetBanScore(senderIP); score != 0 {
			t.Fatalf("%s: altered copy of a worked header added ban score %d", m.name, score)
		}
	}

	const relayIP = "198.51.100.42"
	if !ps.ProcessIncomingBlock(valid, relayIP, relayIP+":19334") {
		t.Fatalf("valid block was rejected after altered copies")
	}
	if score := ps.GetBanScore(relayIP); score != 0 {
		t.Fatalf("relayer of the valid block got ban score %d", score)
	}
	if got := bc.GetLatestBlock().Hash; got != valid.Hash {
		t.Fatalf("tip %s, want valid block %s", got, valid.Hash)
	}
}

// TestBoundBlockHash_OnlyForBoundCopies covers the pushed-block path, which caches the returned
// hash as invalid on failure: an altered copy must yield no hash rather than its claimed one.
func TestBoundBlockHash_OnlyForBoundCopies(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	valid := mineNextTestBlock(t, bc, newTestAccount(t, "miner").Address)

	if got := ps.boundBlockHash(&valid); got != valid.Hash {
		t.Fatalf("bound block: got %q, want %q", got, valid.Hash)
	}
	altered := valid
	altered.Transactions = nil
	if got := ps.boundBlockHash(&altered); got != "" {
		t.Fatalf("altered copy: got %q, want empty", got)
	}
}

func TestProcessIncomingBlock_UnworkedJunkIsStillPenalised(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)

	junk := mineNextTestBlock(t, bc, newTestAccount(t, "miner").Address)
	target := junk.GetTarget()
	for core.HashMeetsTarget(junk.CalculateHash(), target) {
		junk.Nonce++
	}
	calcHash := junk.CalculateHash()
	junk.Hash = strings.Repeat("0", 64)

	const senderIP = "198.51.100.43"
	if ps.ProcessIncomingBlock(junk, senderIP, senderIP+":19334") {
		t.Fatalf("junk block was accepted")
	}
	if score := ps.GetBanScore(senderIP); score < 20 {
		t.Fatalf("sender of a header without work got ban score %d, want >= 20", score)
	}
	if !ps.isBlockNegativeCached(calcHash) {
		t.Fatalf("hash of a header without work was not cached as invalid")
	}
}
