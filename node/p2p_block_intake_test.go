//go:build testhooks

package node

import (
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// remine gives b's current header a valid hash and work, so only the field under test is wrong.
func remine(b core.Block) core.Block {
	target := core.DifficultyToTarget(1)
	for b.Hash = b.CalculateHash(); !core.HashMeetsTarget(b.Hash, target); b.Hash = b.CalculateHash() {
		b.Nonce++
	}
	return b
}

func malformedHeaderBlocks() map[string]core.Block {
	valid := minedTestOrphan(strings.Repeat("ab", 32), 10, core.GenesisMiner, 1000, core.DifficultyToTarget(1))
	with := func(mutate func(b *core.Block)) core.Block {
		b := valid
		mutate(&b)
		return remine(b)
	}
	shortHash := valid
	shortHash.Hash = valid.Hash[:63]
	return map[string]core.Block{
		"index zero":          with(func(b *core.Block) { b.Index = 0 }),
		"negative index":      with(func(b *core.Block) { b.Index = -5 }),
		"short hash":          shortHash,
		"short previous hash": with(func(b *core.Block) { b.PrevHash = "00000000prev" }),
		"long previous hash":  with(func(b *core.Block) { b.PrevHash = strings.Repeat("a", 1<<20) }),
		"long merkle root":    with(func(b *core.Block) { b.MerkleRoot += "00" }),
		"long miner":          with(func(b *core.Block) { b.Miner = strings.Repeat("m", maxHeaderMinerLen+1) }),
		"uppercase target":    with(func(b *core.Block) { b.Target = strings.ToUpper(b.Target) }),
		"long target":         with(func(b *core.Block) { b.Target += "0" }),
	}
}

// TestProcessIncomingBlock_MalformedHeaderRejectedBeforeHashing marks each block's header hash as
// invalid first: a block that reached the hash lookup would add 5 ban score, not 20.
func TestProcessIncomingBlock_MalformedHeaderRejectedBeforeHashing(t *testing.T) {
	ps, _ := newMutatedBlockTestServer(t)
	const senderIP = "198.51.100.61"
	want := 0
	for name, b := range malformedHeaderBlocks() {
		ps.markBlockNegative(b.CalculateHash())
		if ps.ProcessIncomingBlock(b, senderIP, senderIP+":19334") {
			t.Fatalf("%s: block was accepted", name)
		}
		want += 20
		if got := ps.GetBanScore(senderIP); got != want {
			t.Fatalf("%s: ban score %d, want %d", name, got, want)
		}
		if want == 80 { // stay below the ban threshold, which resets the score
			ps.banLock.Lock()
			delete(ps.banScores, senderIP)
			ps.banLock.Unlock()
			want = 0
		}
	}
}

func TestHandlePushedBlocks_MalformedHeaderPenalised(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	for name, b := range malformedHeaderBlocks() {
		const senderIP = "198.51.100.62"
		ps.handlePushedBlocks([]core.Block{b}, senderIP, senderIP+":19334")
		if got := ps.GetBanScore(senderIP); got != 20 {
			t.Fatalf("%s: ban score %d, want 20", name, got)
		}
		ps.banLock.Lock()
		delete(ps.banScores, senderIP)
		ps.banLock.Unlock()
	}
	if h := bc.GetHeight(); h != 0 {
		t.Fatalf("chain height %d after malformed pushes, want 0", h)
	}
}

// TestProcessIncomingBlock_BelowReorgWindowDropped checks both sides of the reorg window. A block
// that forks too deep to ever be adopted is dropped before hashing and without ban score, because
// a peer on an old branch can relay it honestly.
func TestProcessIncomingBlock_BelowReorgWindowDropped(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	ps.Port = "" // keep ProcessIncomingBlock from dialing the test sender for a catch-up sync

	const tip = core.MaxReorganizationDepth + 100
	bc.Lock.Lock()
	realChain := bc.Chain
	bc.Chain = append(append([]core.Block(nil), realChain...), core.Block{Index: tip, Hash: strings.Repeat("cd", 32)})
	bc.Lock.Unlock()
	t.Cleanup(func() {
		bc.Lock.Lock()
		bc.Chain = realChain
		bc.Lock.Unlock()
	})

	const senderIP = "198.51.100.63"
	prev, target := strings.Repeat("ab", 32), core.DifficultyToTarget(1)

	// Forks at height 99, 721 blocks below the tip.
	tooDeep := minedTestOrphan(prev, 100, core.GenesisMiner, 1000, target)
	ps.markBlockNegative(tooDeep.Hash)
	if ps.ProcessIncomingBlock(tooDeep, senderIP, senderIP+":19334") || ps.HasOrphanBlock(tooDeep.Hash) {
		t.Fatalf("block below the reorg window was not dropped")
	}
	if got := ps.GetBanScore(senderIP); got != 0 {
		t.Fatalf("block below the reorg window added ban score %d", got)
	}

	// Forks at height 100, exactly the maximum depth.
	deepest := minedTestOrphan(prev, 101, core.GenesisMiner, 1000, target)
	if !ps.ProcessIncomingBlock(deepest, senderIP, senderIP+":19334") || !ps.HasOrphanBlock(deepest.Hash) {
		t.Fatalf("block at the edge of the reorg window was not buffered")
	}
	if got := ps.GetBanScore(senderIP); got != 0 {
		t.Fatalf("block at the edge of the reorg window added ban score %d", got)
	}
}

// TestHeaderPoWHash_RejectsMalformedTarget uses a target string that does not decode, for which
// GetTarget falls back to the easier target derived from Difficulty.
func TestHeaderPoWHash_RejectsMalformedTarget(t *testing.T) {
	core.LockNetworkForTesting(t)
	target := core.DifficultyToTarget(1)
	b := minedTestOrphan(strings.Repeat("ab", 32), 10, core.GenesisMiner, 1000, target)
	if h, ok := headerPoWHash(b); !ok || h != b.Hash {
		t.Fatalf("well-formed header: hash %q ok %v, want %q", h, ok, b.Hash)
	}
	for _, malformed := range []string{"zz", strings.Repeat("g", 64), strings.ToUpper(b.Target)} {
		altered := b
		altered.Target = malformed
		if _, ok := headerPoWHash(remine(altered)); ok {
			t.Fatalf("target %q: malformed target was accepted", malformed)
		}
	}
}
