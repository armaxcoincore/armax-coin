//go:build testhooks

package node

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestBlockWithCoinbaseSenderPubIsRefused offers blocks whose coinbase carries a sender key, as an
// orphan and as a successor of the tip. The same blocks without the key are accepted.
func TestBlockWithCoinbaseSenderPubIsRefused(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetBlockBinarySizeActivationHeight(1)
	target := core.DifficultyToTarget(1)
	core.SetTargetOverrideForTesting(target)
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	t.Setenv("ARMX_ALLOW_PRIVATE_PEERS", "1")
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	ps := NewPeerServer(getFreePort(t), bc)

	mined := func(prevHash string, index int, key string) core.Block {
		coinbase := core.Transaction{
			Sender: "SYSTEM", SenderPub: key, Recipient: core.GenesisMiner,
			Amount: core.InitialReward, Nonce: int64(index), Signature: "REWARD_SIG",
		}
		b := *core.NewBlock([]core.Transaction{coinbase}, prevHash, index, core.GenesisMiner, target)
		for b.Hash = b.CalculateHash(); !core.HashMeetsTarget(b.Hash, target); b.Hash = b.CalculateHash() {
			b.Nonce++
		}
		return b
	}
	key := strings.Repeat("a", 1<<20)
	unknownParent := strings.Repeat("ab", 32)
	const badPeer, goodPeer = "198.51.100.1", "198.51.100.2"

	orphan := mined(unknownParent, 5, key)
	if ps.AddOrphanBlock(orphan, badPeer) || ps.HasOrphanBlock(orphan.Hash) {
		t.Error("orphan block with a coinbase key was stored")
	}
	score := ps.GetBanScore(badPeer)
	if score == 0 {
		t.Error("the sender of the orphan block got no ban score")
	}
	if tip := bc.GetLatestBlock(); ps.ProcessIncomingBlock(mined(tip.Hash, 1, key), badPeer, badPeer+":8555") {
		t.Error("tip successor with a coinbase key was accepted")
	}
	if got := ps.GetBanScore(badPeer); got <= score {
		t.Errorf("ban score after the second block = %d, want more than %d", got, score)
	}

	if !ps.AddOrphanBlock(mined(unknownParent, 5, ""), goodPeer) {
		t.Error("orphan block without a coinbase key was refused")
	}
	if tip := bc.GetLatestBlock(); !ps.ProcessIncomingBlock(mined(tip.Hash, 1, ""), goodPeer, goodPeer+":8555") {
		t.Error("tip successor without a coinbase key was refused")
	}
	if got := ps.GetBanScore(goodPeer); got != 0 {
		t.Errorf("ban score of the sender of valid blocks = %d, want 0", got)
	}
}
