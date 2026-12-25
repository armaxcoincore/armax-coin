//go:build testhooks

package node

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// startSyncPeer runs a peer that claims to be ahead of any test chain and serves blocks, which
// start at height 1, in answer to GET_BLOCK_RANGE.
func startSyncPeer(t *testing.T, blocks []core.Block) string {
	t.Helper()
	netID := core.NetworkID()
	return startScriptedPeer(t, func(msg rawInboundMessage) *Message {
		switch msg.Type {
		case "GET_HEIGHT":
			return &Message{NetworkID: netID, Type: "HEIGHT_RESPONSE", Payload: HeightResponse{
				Height: len(blocks), LatestHash: blocks[len(blocks)-1].Hash, Chainwork: "1" + strings.Repeat("0", 60),
			}}
		case "GET_FORKPOINT":
			return &Message{NetworkID: netID, Type: "FORKPOINT_RESPONSE", Payload: ForkpointResponse{AncestorHeight: 0, AncestorHash: blocks[0].PrevHash}}
		case "GET_BLOCK_RANGE":
			var req BlockRangeRequest
			if json.Unmarshal(msg.Payload, &req) != nil || req.FromIndex < 1 || req.FromIndex > len(blocks) {
				return nil
			}
			return &Message{NetworkID: netID, Type: "BLOCK_RANGE_RESPONSE", Payload: BlockRangeResponse{
				FromIndex: req.FromIndex, ToIndex: len(blocks), Blocks: blocks[req.FromIndex-1:],
			}}
		}
		return nil
	})
}

// closeConnection is returned by a scripted peer to close the connection instead of answering.
var closeConnection = &Message{}

// startScriptedPeer runs a TLS peer that answers each message with the result of respond, which can
// run concurrently for several connections. A nil result sends no answer.
func startScriptedPeer(t *testing.T, respond func(msg rawInboundMessage) *Message) string {
	t.Helper()
	tlsConfig, err := EnsureNodeTLSConfig(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureNodeTLSConfig: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, _ := UpgradeToEncryptedTransportWithConfig(raw, tlsConfig)
				if conn == nil {
					_ = raw.Close()
					return
				}
				defer conn.Close()
				reader := bufio.NewReader(conn)
				for {
					_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
					line, err := readBoundedLine(reader, MaxIncomingPacketSize)
					if err != nil {
						return
					}
					var msg rawInboundMessage
					if json.Unmarshal([]byte(line), &msg) != nil {
						return
					}
					if resp := respond(msg); resp == closeConnection {
						return
					} else if resp != nil {
						data, _ := json.Marshal(resp)
						if _, err := conn.Write(append(data, '\n')); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// linkedTestBlocks mines count coinbase-only blocks on top of parent.
func linkedTestBlocks(parent core.Block, count int) []core.Block {
	target := core.DifficultyToTarget(1)
	blocks := make([]core.Block, 0, count)
	for i := 0; i < count; i++ {
		parent = minedTestOrphan(parent.Hash, parent.Index+1, core.GenesisMiner, parent.Timestamp+core.TargetBlockTimeSeconds, target)
		blocks = append(blocks, parent)
	}
	return blocks
}

// claimHardestTarget returns b with a target its hash does not meet, while the hash stays consistent
// with the header.
func claimHardestTarget(b core.Block) core.Block {
	b.Target = fmt.Sprintf("%064x", 1)
	b.Hash = b.CalculateHash()
	return b
}

func TestFirstBlockWithoutWork(t *testing.T) {
	core.LockNetworkForTesting(t)
	blocks := linkedTestBlocks(core.GetGenesisBlock(), 3)
	if got := firstBlockWithoutWork(blocks); got != -1 {
		t.Fatalf("valid segment: position %d, want -1", got)
	}
	if got := firstBlockWithoutWork(nil); got != -1 {
		t.Fatalf("empty segment: position %d, want -1", got)
	}
	cases := map[string]func(b *core.Block){
		"unmet target":         func(b *core.Block) { *b = claimHardestTarget(*b) },
		"foreign hash":         func(b *core.Block) { b.Hash = strings.Repeat("00", 32) },
		"altered body root":    func(b *core.Block) { b.MerkleRoot = strings.Repeat("cd", 32) },
		"malformed target":     func(b *core.Block) { b.Target = strings.ToUpper(b.Target); *b = remine(*b) },
		"oversized miner":      func(b *core.Block) { b.Miner = strings.Repeat("m", maxHeaderMinerLen+1); *b = remine(*b) },
		"missing claimed hash": func(b *core.Block) { b.Hash = "" },
	}
	for name, change := range cases {
		altered := append([]core.Block(nil), blocks...)
		change(&altered[1])
		if got := firstBlockWithoutWork(altered); got != 1 {
			t.Errorf("%s: position %d, want 1", name, got)
		}
	}
}

// TestFirstBlockWithoutWork_AcceptsHistoricalTestnetTarget uses the header of Testnet block #521.
// Its target is above the network limit for ArmaxHash blocks, as are those of #522 to #545, so
// applying that limit to synchronized blocks would stop every new node at this height. The limit
// itself is relaxed in test binaries, hence the explicit comparison.
func TestFirstBlockWithoutWork_AcceptsHistoricalTestnetTarget(t *testing.T) {
	core.LockNetworkForTesting(t)
	block := core.Block{
		Index:      521,
		Timestamp:  1792639283,
		PrevHash:   "000cfc500eca4f80c3f6c0423bf787b2c3e067a2da650f0ab21d8f60060c4e8e",
		MerkleRoot: "d04d3dce7e6ed97b6aecee8e68592389664d08b8c7b02f1e4fe218d81b3b7231",
		Miner:      "armx1cdj242tzwrp5uutzyktj0p4jsyl0s06ahxfk3xzv0vqgnn438e7s2ps308",
		Nonce:      184000896,
		Difficulty: 3,
		Target:     "002508f3f82a86daca008f3f82a86daca008f3f82a86daca008f3f82a86dac9d",
		Hash:       "00038088c75d5f8c82db2ad6488dc6fead7a781da6b923aa4f7c0ebc9d3890ce",
	}
	if block.GetTarget().Cmp(core.GetArmaxHashPowLimit()) <= 0 {
		t.Fatal("test setup: the target of block #521 is expected to be above the network limit")
	}
	if got := firstBlockWithoutWork([]core.Block{block}); got != -1 {
		t.Fatal("a valid historical block was reported as having no work")
	}
}

// TestRequestChainSync_SegmentWithoutWorkRejected synchronizes from a peer whose second block
// claims work it does not have. The segment must be refused as it arrives: no block is adopted, the
// state is not cloned, and the peer gets the ban score of an invalid segment.
func TestRequestChainSync_SegmentWithoutWorkRejected(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	ps.AllowPrivatePeers = true
	ps.RequireTLS = false
	t.Cleanup(ps.Stop)

	blocks := linkedTestBlocks(bc.GetLatestBlock(), 2)
	blocks[1] = claimHardestTarget(blocks[1])

	clones := atomic.LoadInt64(&core.CloneCount)
	ps.RequestChainSync(startSyncPeer(t, blocks))

	if h := bc.GetHeight(); h != 0 {
		t.Errorf("height after an invalid segment = %d, want 0", h)
	}
	if got := atomic.LoadInt64(&core.CloneCount) - clones; got != 0 {
		t.Errorf("state was cloned %d times for an invalid segment", got)
	}
	if got := ps.GetBanScore("127.0.0.1"); got != 50 {
		t.Errorf("ban score = %d, want 50", got)
	}
}

// TestRequestChainSync_ValidSegmentAdopted is the counterpart with an honest peer.
func TestRequestChainSync_ValidSegmentAdopted(t *testing.T) {
	ps, bc := newMutatedBlockTestServer(t)
	ps.AllowPrivatePeers = true
	ps.RequireTLS = false
	t.Cleanup(ps.Stop)

	blocks := linkedTestBlocks(bc.GetLatestBlock(), 3)
	ps.RequestChainSync(startSyncPeer(t, blocks))

	if tip := bc.GetLatestBlock(); tip.Hash != blocks[2].Hash {
		t.Errorf("tip after sync = #%d, want #3", tip.Index)
	}
	if got := ps.GetBanScore("127.0.0.1"); got != 0 {
		t.Errorf("ban score = %d, want 0", got)
	}
}
