package node

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestProcessIncomingTx_OrphanFeeCheckAndWitnessSeen verifies that the orphan path applies the
// mempool size and relay-fee limits before holding a transaction or marking it seen, and that the
// seen set is keyed by witness hash so a re-encoded copy sharing the transaction hash cannot hide
// the original.
func TestProcessIncomingTx_OrphanFeeCheckAndWitnessSeen(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	t.Setenv("ARMX_ALLOW_PRIVATE_PEERS", "1")

	bc := core.NewBlockchain(1)
	bc.StoragePath = filepath.Join(t.TempDir(), "node", "blockchain.db")
	defer bc.Close()
	ps := NewPeerServer(getFreePort(t), bc)

	sender := newTestAccount(t, "sender")
	senderHex, err := core.AddressToHex(sender.Address)
	if err != nil {
		t.Fatalf("AddressToHex: %v", err)
	}
	bc.State.Accounts[senderHex] = core.AccountState{Balance: 100 * core.CoinUnit}
	recip := newTestAccount(t, "recip").Address

	signed := func(nonce, fee int64) core.Transaction {
		tx := core.Transaction{
			Sender:    sender.Address,
			SenderPub: sender.PubHex,
			Recipient: recip,
			Amount:    core.CoinUnit,
			Fee:       fee,
			Nonce:     nonce,
		}
		if err := tx.Sign(sender.PrivKey); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return tx
	}
	goodFee := core.MinRelayFee * 12

	t.Run("policy helper rejects oversized and underpaying orphans", func(t *testing.T) {
		ok := signed(2, goodFee)
		if err := ps.checkOrphanTxPolicy(&ok); err != nil {
			t.Fatalf("well-formed orphan rejected: %v", err)
		}

		low := ok
		low.Fee = core.CalculateMinMempoolFee(core.FeeEffectiveTxSize(&low, 1)) - 1
		low.InvalidateCache()
		if err := ps.checkOrphanTxPolicy(&low); err == nil {
			t.Fatal("orphan paying below the relay fee passed the policy check")
		}

		big := ok
		big.Preimage = strings.Repeat("a", core.MaxTxSize)
		big.InvalidateCache()
		if err := ps.checkOrphanTxPolicy(&big); err == nil {
			t.Fatal("orphan above MaxTxSize passed the policy check")
		}
	})

	t.Run("underpaying orphan is neither held nor marked seen", func(t *testing.T) {
		low := signed(2, core.MinRelayFee)
		if ps.ProcessIncomingTx(low, "198.51.100.10") {
			t.Fatal("underpaying out-of-order transaction was accepted")
		}
		if ps.HasOrphanTx(low.HashHex()) {
			t.Fatal("underpaying transaction entered the orphan pool")
		}
		if ps.isTxSeen(low.WitnessHashHex()) {
			t.Fatal("underpaying transaction was marked seen")
		}
	})

	t.Run("re-encoded copy does not hide the original", func(t *testing.T) {
		orig := signed(2, goodFee)
		copyTx := orig
		copyTx.Signature = strings.ToUpper(orig.Signature)
		copyTx.InvalidateCache()
		if copyTx.HashHex() != orig.HashHex() || copyTx.WitnessHashHex() == orig.WitnessHashHex() {
			t.Fatal("test setup: copy must share HashHex and differ in WitnessHashHex")
		}

		if !ps.ProcessIncomingTx(copyTx, "198.51.100.11") {
			t.Fatal("re-encoded out-of-order copy was not held as an orphan")
		}
		if ps.isTxSeen(orig.WitnessHashHex()) {
			t.Fatal("re-encoded copy marked the original witness hash seen")
		}
		if !ps.ProcessIncomingTx(orig, "198.51.100.12") {
			t.Fatal("original transaction was dropped after a re-encoded copy arrived first")
		}
		// Only the held copy was verified. The original is covered by it and must stay unmarked, so
		// it is processed again if the held copy is evicted.
		if ps.isTxSeen(orig.WitnessHashHex()) || !ps.isTxSeen(copyTx.WitnessHashHex()) {
			t.Fatal("only the held copy may be marked seen")
		}
		if !ps.HasOrphanTx(orig.HashHex()) {
			t.Fatal("orphan pool lost the transaction")
		}

		if !ps.ProcessIncomingTx(signed(1, goodFee), "198.51.100.12") {
			t.Fatal("predecessor transaction was rejected")
		}
		bc.Lock.RLock()
		mempoolLen := len(bc.Mempool)
		bc.Lock.RUnlock()
		if mempoolLen != 2 {
			t.Fatalf("expected predecessor and promoted orphan in mempool, got %d", mempoolLen)
		}
		if ps.HasOrphanTx(orig.HashHex()) {
			t.Fatal("promoted orphan still in the orphan pool")
		}
	})
}
