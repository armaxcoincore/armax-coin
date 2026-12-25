//go:build testhooks

package node

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newPinTestServer returns a stopped PeerServer with TOFU enabled whose peer store is in dir.
func newPinTestServer(t *testing.T, dir string) *PeerServer {
	t.Helper()
	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	ps.AllowPrivatePeers = true
	ps.DisableSubnetLimit = true
	ps.P2PTOFU = true
	return ps
}

// queuedWriterContext is a context that never ends. When it is polled by a goroutine that holds the
// lifecycle lock for reading, it returns only after a writer has queued for that lock, as a
// concurrent Stop does. A second read lock taken by the same goroutine then blocks forever.
type queuedWriterContext struct {
	context.Context
	ps     *PeerServer
	queued atomic.Int32 // writers that were left waiting
}

func (c *queuedWriterContext) Err() error {
	if c.ps.lifecycleLock.TryLock() {
		c.ps.lifecycleLock.Unlock()
		return nil
	}
	var ran atomic.Bool
	go func() {
		c.ps.lifecycleLock.Lock()
		defer c.ps.lifecycleLock.Unlock()
		ran.Store(true)
	}()
	for c.ps.lifecycleLock.TryRLock() {
		c.ps.lifecycleLock.RUnlock()
		if ran.Load() {
			// The caller does not hold the lock. It was only taken for a moment by an earlier writer.
			return nil
		}
		time.Sleep(time.Millisecond)
	}
	c.queued.Add(1)
	return nil
}

func TestReseedPeersCompletesWhileStopWaitsForLifecycleLock(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := newPinTestServer(t, dir)

	seed := "seed.example.invalid:19335"
	ps.recordSeedPeers([]string{seed})
	ps.seedMu.Lock()
	ps.resolveSeed = func(context.Context, string, bool) []string { return []string{"203.0.113.20:19335"} }
	ps.seedMu.Unlock()

	ctx := &queuedWriterContext{Context: context.Background(), ps: ps}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ps.reseedPeers(ctx, false)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("reseedPeers and a writer waiting for the lifecycle lock block each other")
	}
	if ctx.queued.Load() == 0 {
		t.Fatal("the test never queued a writer while reseedPeers held the lifecycle lock")
	}
	if !ps.isSeedEndpoint("203.0.113.20:19335") {
		t.Error("the resolved seed address was not recorded")
	}
}

func TestFullPinTableStillAcceptsNewPeers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := newPinTestServer(t, dir)

	ps.Lock.Lock()
	for i := range maxTOFUPins {
		ps.recordTOFUPinLocked(fmt.Sprintf("198.18.%d.%d:19335", i/250, i%250), fmt.Sprintf("%064x", i+1))
	}
	ps.Lock.Unlock()

	newPeer := "203.0.113.41:19335"
	fp := strings.Repeat("a1", 32)
	if err := ps.VerifyOrRecordTOFU(newPeer, &mockTLSConn{fingerprint: fp}); err != nil {
		t.Fatalf("a full pin table refused a new peer: %v", err)
	}
	if err := ps.VerifyOrRecordTOFU(newPeer, &mockTLSConn{fingerprint: strings.Repeat("b2", 32)}); err == nil {
		t.Error("the new peer was not pinned")
	}
	ps.Lock.RLock()
	size := len(ps.tofuPins)
	ps.Lock.RUnlock()
	if size > maxTOFUPins {
		t.Errorf("pin table has %d entries, limit %d", size, maxTOFUPins)
	}

	reloaded := newPinTestServer(t, dir)
	if err := reloaded.VerifyOrRecordTOFU("203.0.113.42:19335", &mockTLSConn{fingerprint: fp}); err != nil {
		t.Errorf("a full pin table refused a new peer after a restart: %v", err)
	}
}

// setPinUse sets the time of the last use of an existing pin.
func setPinUse(t *testing.T, ps *PeerServer, endpoint string, lastUsed time.Time) {
	t.Helper()
	ps.Lock.Lock()
	defer ps.Lock.Unlock()
	pin, ok := ps.tofuPins[endpoint]
	if !ok {
		t.Fatalf("%s has no pin", endpoint)
	}
	pin.lastUsed = lastUsed
	ps.tofuPins[endpoint] = pin
}

func hasPin(ps *PeerServer, endpoint string) bool {
	ps.Lock.RLock()
	defer ps.Lock.RUnlock()
	_, ok := ps.tofuPins[endpoint]
	return ok
}

// TestPinTableReplacesOldestUnusedPin fills the table and gives the three oldest pins to a seed, to a
// peer in the address book and to a peer that left it. Only the last one may give way.
func TestPinTableReplacesOldestUnusedPin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := newPinTestServer(t, dir)
	now := time.Now()

	const seed, booked, evicted = "203.0.113.50:19335", "203.0.113.51:19335", "203.0.113.52:19335"
	ps.recordSeedPeers([]string{seed})
	if err := ps.VerifyOrRecordTOFU(booked, &mockTLSConn{fingerprint: strings.Repeat("c3", 32)}); err != nil {
		t.Fatal(err)
	}
	ps.Lock.Lock()
	ps.storeTOFUPinLocked(seed, strings.Repeat("d4", 32), now.Add(-5*time.Hour))
	ps.storeTOFUPinLocked(evicted, strings.Repeat("e5", 32), now.Add(-3*time.Hour))
	for i := 0; len(ps.tofuPins) < maxTOFUPins; i++ {
		ps.storeTOFUPinLocked(fmt.Sprintf("198.18.%d.%d:19335", i/250, i%250), fmt.Sprintf("%064x", i+1), now.Add(-time.Hour))
	}
	ps.Lock.Unlock()
	setPinUse(t, ps, booked, now.Add(-4*time.Hour))

	const added = "203.0.113.53:19335"
	if err := ps.VerifyOrRecordTOFU(added, &mockTLSConn{fingerprint: strings.Repeat("f6", 32)}); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{seed, booked, added, "198.18.0.0:19335"} {
		if !hasPin(ps, endpoint) {
			t.Errorf("pin of %s is missing", endpoint)
		}
	}
	if hasPin(ps, evicted) {
		t.Error("the oldest pin outside the address book was not replaced")
	}
}

// TestPinRetentionEnds checks that the pin of a peer that left the address book holds for the whole
// retention, also across a restart, and that the endpoint can be learned again afterwards.
func TestPinRetentionEnds(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := newPinTestServer(t, dir)

	const evicted, booked, seed = "203.0.113.60:19335", "203.0.113.61:19335", "203.0.113.62:19335"
	oldFP, newFP := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	for _, endpoint := range []string{evicted, booked, seed} {
		if err := ps.VerifyOrRecordTOFU(endpoint, &mockTLSConn{fingerprint: oldFP}); err != nil {
			t.Fatal(err)
		}
	}
	for range MaxPeerFailures {
		if err := ps.RecordPeerFailure(evicted); err != nil {
			t.Fatal(err)
		}
	}
	setPinUse(t, ps, evicted, time.Now().Add(-tofuPinRetention+time.Hour))
	ps.pruneStaleRuntimeMaps()
	if err := ps.VerifyOrRecordTOFU(evicted, &mockTLSConn{fingerprint: newFP}); err == nil {
		t.Fatal("the pin ended before its retention")
	}

	// An announcement of the address by other peers must not extend the retention.
	if err := ps.AddPeer(evicted); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-tofuPinRetention - time.Hour)
	for _, endpoint := range []string{evicted, booked, seed} {
		setPinUse(t, ps, endpoint, past)
	}
	if err := ps.savePeers(); err != nil {
		t.Fatal(err)
	}

	reloaded := newPinTestServer(t, dir)
	reloaded.recordSeedPeers([]string{seed})
	reloaded.Lock.Lock()
	restored := reloaded.tofuPins[evicted]
	delete(reloaded.triedPeers, seed) // seeds stay pinned without an address book entry
	reloaded.Lock.Unlock()
	if restored.fp != oldFP || restored.lastUsed.Unix() != past.Unix() {
		t.Fatalf("restored pin = %+v, want %s last used at %v", restored, oldFP, past)
	}

	reloaded.pruneStaleRuntimeMaps()
	for _, endpoint := range []string{booked, seed} {
		if err := reloaded.VerifyOrRecordTOFU(endpoint, &mockTLSConn{fingerprint: newFP}); err == nil {
			t.Errorf("%s lost its pin", endpoint)
		}
	}
	if err := reloaded.VerifyOrRecordTOFU(evicted, &mockTLSConn{fingerprint: newFP}); err != nil {
		t.Errorf("the endpoint cannot be learned again after the retention: %v", err)
	}
	if err := reloaded.VerifyOrRecordTOFU(evicted, &mockTLSConn{fingerprint: oldFP}); err == nil {
		t.Error("the new identity was not pinned")
	}
}

func TestStoredPinUse(t *testing.T) {
	now := time.Now()
	earlier := now.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		unix int64
		want time.Time
	}{
		{"missing", 0, now},
		{"negative", -1, now},
		{"past", earlier.Unix(), time.Unix(earlier.Unix(), 0)},
		{"future", now.Add(time.Hour).Unix(), now},
	} {
		if got := storedPinUse(tc.unix, now); !got.Equal(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestInboundPinOfSeedWithoutBookEntry checks that nobody can connect from the address of a seed with
// another identity while the seed has no verified entry in the address book.
func TestInboundPinOfSeedWithoutBookEntry(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := newPinTestServer(t, dir)
	const ip = "203.0.113.70"
	fp := strings.Repeat("a1", 32)
	ps.recordSeedPeers([]string{ip + ":19335"})
	ps.Lock.Lock()
	ps.recordTOFUPinLocked(ip+":19335", fp)
	ps.Lock.Unlock()

	if err := ps.verifyOrRecordInboundIdentity(ip, strings.Repeat("b2", 32)); err == nil {
		t.Error("another identity was accepted from the address of a seed")
	}
	if err := ps.verifyOrRecordInboundIdentity(ip, fp); err != nil {
		t.Errorf("the seed itself was refused: %v", err)
	}
}

// TestSetDataDirLoadsPeersIntoRoutingTable switches to a data directory with a stored peer.
func TestSetDataDirLoadsPeersIntoRoutingTable(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	t.Setenv("ARMX_DATA_DIR", first)
	const known = "203.0.113.80:19335"
	if err := newPinTestServer(t, second).VerifyOrRecordTOFU(known, &mockTLSConn{fingerprint: strings.Repeat("a1", 32)}); err != nil {
		t.Fatal(err)
	}

	ps := newPinTestServer(t, first)
	if got := ps.DHT.GetAllAddresses(); len(got) != 0 {
		t.Fatalf("routing table starts with %v", got)
	}
	if err := ps.SetDataDir(second); err != nil {
		t.Fatal(err)
	}
	if got := ps.DHT.GetAllAddresses(); len(got) != 1 || got[0] != known {
		t.Errorf("routing table = %v, want [%s]", got, known)
	}
}

// TestRefusedStoreSwitchKeepsUnsavedPeers checks that a refused switch does not lose the peer updates
// that still have to be written to the current store.
func TestRefusedStoreSwitchKeepsUnsavedPeers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := newPinTestServer(t, dir)
	ps.tofuLock.Lock()
	ps.pendingTOFU["203.0.113.90:19335"] = &pendingPin{done: make(chan struct{})}
	ps.tofuLock.Unlock()
	isDirty := func() bool {
		ps.savePeersLock.Lock()
		defer ps.savePeersLock.Unlock()
		return ps.peerStoreDirty
	}
	ps.savePeersLock.Lock()
	ps.peerStoreDirty = true
	ps.savePeersLock.Unlock()

	if err := ps.SetDataDir(t.TempDir()); err == nil {
		t.Error("the data directory changed while a pin was pending")
	}
	if err := ps.SetNetworkID("ARMX-TESTNET-1"); err == nil {
		t.Error("the network changed while a pin was pending")
	}
	if !isDirty() {
		t.Error("the refused switch dropped the unsaved peer updates")
	}
}

// TestInboundFromEvictedPeerAddress covers a node that was reinstalled, or another node that took
// over the address, after the peer left the address book: it may connect to this node, while
// outbound connections to the pinned endpoint still require the old identity.
func TestInboundFromEvictedPeerAddress(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := newPinTestServer(t, dir)

	const ip = "203.0.113.43"
	endpoint := ip + ":19335"
	oldFP, newFP := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	if err := ps.VerifyOrRecordTOFU(endpoint, &mockTLSConn{fingerprint: oldFP}); err != nil {
		t.Fatalf("first contact: %v", err)
	}
	if err := ps.verifyOrRecordInboundIdentity(ip, newFP); err == nil {
		t.Fatal("a peer in the address book must keep its identity on inbound connections")
	}
	for range MaxPeerFailures {
		if err := ps.RecordPeerFailure(endpoint); err != nil {
			t.Fatalf("RecordPeerFailure: %v", err)
		}
	}
	if ps.HasPeer(endpoint) {
		t.Fatal("the peer was not evicted")
	}

	if err := ps.verifyOrRecordInboundIdentity(ip, newFP); err != nil {
		t.Errorf("inbound connection refused because of a peer that left the address book: %v", err)
	}
	if err := ps.VerifyOrRecordTOFU(endpoint, &mockTLSConn{fingerprint: newFP}); err == nil {
		t.Error("the pin of the outbound endpoint did not survive the eviction")
	}
}

// TestSyncFromPeer_LocalStorageFailureIsNotHeldAgainstPeer closes the local store, so blocks from an
// honest peer cannot be saved. The peer must stay eligible and its claim must keep holding the gate.
func TestSyncFromPeer_LocalStorageFailureIsNotHeldAgainstPeer(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	peer := honestSyncPeer(genesis, linkedTestBlocks(genesis, 3))
	addr := peer.start(t)
	if err := bc.Close(); err != nil {
		t.Fatalf("close the local store: %v", err)
	}

	for round := 1; round <= syncClaimRefutedAfter; round++ {
		if got := ps.syncFromPeer(addr); got != syncSkipped {
			t.Errorf("round %d: outcome = %d, want %d", round, got, syncSkipped)
		}
		endSyncCooldowns(ps)
	}
	if len(peer.rangeStarts()) == 0 {
		t.Fatal("the peer was never asked for blocks")
	}
	if h := bc.GetHeight(); h != 0 {
		t.Fatalf("height = %d, want 0 because the store is closed", h)
	}
	if n := ps.syncFailureCount(addr); n != 0 {
		t.Errorf("%d sync failures were recorded against the peer", n)
	}
	if n := recordedPeerFailures(ps, addr); n > 0 {
		t.Errorf("%d connection failures were recorded against the peer", n)
	}
	if st := ps.GetSyncStatus(); st.BestPeerHeight != 3 {
		t.Errorf("best peer height = %d, want 3", st.BestPeerHeight)
	}
}

// TestDialFallbackHasItsOwnTimeout uses a server that ignores the TLS handshake on the first
// connection. The plaintext fallback must not inherit the time the TLS attempt has used up.
func TestDialFallbackHasItsOwnTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()

	conn, isTLS, err := dialEncryptedWithFallbackForNetwork("ARMX-TESTNET-1", ln.Addr().String(), 300*time.Millisecond, true, nil)
	if err != nil {
		t.Fatalf("plaintext fallback failed: %v", err)
	}
	defer conn.Close()
	if isTLS {
		t.Error("connection reported as TLS")
	}
}
