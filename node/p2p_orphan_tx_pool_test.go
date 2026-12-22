package node

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// newOrphanTxTestServer returns a peer server and a function that signs a transfer with the given
// nonce from one funded sender whose next nonce is 1.
func newOrphanTxTestServer(t *testing.T) (*PeerServer, *core.Blockchain, func(nonce int64) core.Transaction) {
	t.Helper()
	t.Setenv("ARMX_ALLOW_PRIVATE_PEERS", "1")
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "orphan_tx.db"))
	if err != nil {
		t.Fatalf("NewBlockchainWithStoragePath: %v", err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	ps := NewPeerServer(getFreePort(t), bc, t.TempDir())

	sender, recipient := newTestAccount(t, "sender"), newTestAccount(t, "recipient")
	senderHex, err := core.AddressToHex(sender.Address)
	if err != nil {
		t.Fatalf("AddressToHex: %v", err)
	}
	bc.State.Lock.Lock()
	bc.State.Accounts[senderHex] = core.AccountState{Balance: 1000 * core.CoinUnit}
	bc.State.Lock.Unlock()

	return ps, bc, func(nonce int64) core.Transaction {
		tx := core.Transaction{
			Sender:    sender.Address,
			SenderPub: sender.PubHex,
			Recipient: recipient.Address,
			Amount:    core.CoinUnit,
			Fee:       core.MinRelayFee * 12,
			Nonce:     nonce,
		}
		if err := tx.Sign(sender.PrivKey); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return tx
	}
}

func mempoolLen(bc *core.Blockchain) int {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return len(bc.Mempool)
}

func TestProcessIncomingTx_OrphanNonceWindow(t *testing.T) {
	ps, _, signed := newOrphanTxTestServer(t)
	const peerIP = "198.51.100.21"
	const next = int64(1)
	for _, tc := range []struct {
		nonce int64
		held  bool
	}{
		{-1, false},
		{0, false},
		{next + 1, true},
		{next + MaxOrphanTxNonceGap, true},
		{next + MaxOrphanTxNonceGap + 1, false},
	} {
		tx := signed(tc.nonce)
		if got := ps.ProcessIncomingTx(tx, peerIP); got != tc.held || ps.HasOrphanTx(tx.HashHex()) != tc.held {
			t.Fatalf("nonce %d: accepted %v, held %v, want %v", tc.nonce, got, ps.HasOrphanTx(tx.HashHex()), tc.held)
		}
		if ps.isTxSeen(tx.WitnessHashHex()) != tc.held {
			t.Fatalf("nonce %d: seen = %v, want %v", tc.nonce, !tc.held, tc.held)
		}
	}
}

// TestOrphanTxs_DroppedTxCanBeRelayedAgain checks that a transaction leaving the pool without being
// promoted is also forgotten by the duplicate filter.
func TestOrphanTxs_DroppedTxCanBeRelayedAgain(t *testing.T) {
	ps, _, signed := newOrphanTxTestServer(t)
	const peerIP, otherIP = "198.51.100.22", "198.51.100.23"
	tx := signed(5)
	hold := func() {
		t.Helper()
		if !ps.ProcessIncomingTx(tx, peerIP) || !ps.isTxSeen(tx.WitnessHashHex()) {
			t.Fatal("out-of-order transaction was not held and marked seen")
		}
	}
	checkDropped := func(how string) {
		t.Helper()
		if ps.HasOrphanTx(tx.HashHex()) {
			t.Fatalf("%s: transaction is still held", how)
		}
		if ps.isTxSeen(tx.WitnessHashHex()) {
			t.Fatalf("%s: dropped transaction is still marked seen", how)
		}
	}

	hold()
	ps.orphanLock.Lock()
	ps.orphanTxs[tx.HashHex()].AddedAt = time.Now().Add(-time.Minute)
	for i := 1; i < MaxOrphanTxs; i++ {
		ps.orphanTxs[fmt.Sprintf("filler-%03d", i)] = &orphanTxEntry{PeerIP: peerIP, AddedAt: time.Now()}
	}
	ps.orphanLock.Unlock()
	if !ps.ProcessIncomingTx(signed(6), otherIP) {
		t.Fatal("orphan was rejected at the global limit")
	}
	checkDropped("eviction")

	ps.orphanLock.Lock()
	ps.orphanTxs = make(map[string]*orphanTxEntry)
	ps.orphanLock.Unlock()
	hold()
	ps.orphanLock.Lock()
	ps.orphanTxs[tx.HashHex()].AddedAt = time.Now().Add(-OrphanTxExpiry - time.Second)
	ps.orphanLock.Unlock()
	ps.pruneStaleRuntimeMaps()
	checkDropped("expiry")
	hold()
}

func TestIsTxSeen_Expires(t *testing.T) {
	ps := &PeerServer{}
	ps.markTxSeen("tx")
	if !ps.isTxSeen("tx") {
		t.Fatal("marked transaction is not seen")
	}
	ps.seenTxs["tx"] = time.Now().Add(-seenTxTTL - time.Second)
	if ps.isTxSeen("tx") {
		t.Fatal("transaction is still seen after the TTL")
	}
}

// TestProcessOrphanTxs_DebouncedScanIsDeferred admits the predecessor right after another scan. The
// orphans it unblocks must be promoted without any further transaction or block arriving.
func TestProcessOrphanTxs_DebouncedScanIsDeferred(t *testing.T) {
	ps, bc, signed := newOrphanTxTestServer(t)
	const peerIP = "198.51.100.24"
	const last = int64(9) // a run longer than the rescan depth
	for nonce := last; nonce > 1; nonce-- {
		if !ps.ProcessIncomingTx(signed(nonce), peerIP) {
			t.Fatalf("nonce %d was not held", nonce)
		}
	}
	first := signed(1)
	ps.orphanLock.Lock()
	ps.lastOrphanScan = time.Now().Add(orphanTxScanDebounce) // the admission scan falls in the window
	ps.orphanLock.Unlock()
	if !ps.ProcessIncomingTx(first, peerIP) {
		t.Fatal("predecessor was rejected")
	}
	if n := mempoolLen(bc); n != 1 {
		t.Fatalf("mempool holds %d transactions before the deferred scan, want 1", n)
	}

	deadline := time.Now().Add(15 * time.Second)
	for mempoolLen(bc) != int(last) {
		if time.Now().After(deadline) {
			t.Fatalf("mempool holds %d transactions, want %d", mempoolLen(bc), last)
		}
		time.Sleep(20 * time.Millisecond)
	}
	ps.orphanLock.Lock()
	defer ps.orphanLock.Unlock()
	if ps.orphanScanPending {
		t.Fatal("deferred scan is still marked pending")
	}
}

// TestProcessOrphanTxs_DropsConfirmedNonce checks that an orphan whose nonce was used by a
// confirmed transaction leaves the pool instead of being retried until it expires.
func TestProcessOrphanTxs_DropsConfirmedNonce(t *testing.T) {
	ps, bc, signed := newOrphanTxTestServer(t)
	stale, waiting := signed(2), signed(5)
	for _, tx := range []core.Transaction{stale, waiting} {
		if !ps.ProcessIncomingTx(tx, "198.51.100.25") {
			t.Fatalf("nonce %d was not held", tx.Nonce)
		}
	}
	senderHex, _ := core.AddressToHex(stale.Sender)
	bc.State.Lock.Lock()
	account := bc.State.Accounts[senderHex]
	account.Nonce = 2
	bc.State.Accounts[senderHex] = account
	bc.State.Lock.Unlock()

	ps.processOrphanTxs()
	if ps.HasOrphanTx(stale.HashHex()) {
		t.Fatal("orphan with a confirmed nonce is still held")
	}
	if !ps.HasOrphanTx(waiting.HashHex()) {
		t.Fatal("orphan still waiting for its predecessor was dropped")
	}
}
