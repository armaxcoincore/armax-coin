package node

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/wallet"
)

func TestStopWithTimeoutCancelsTarpitDialQuickly(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer(getFreePort(t), nil, dir, "ARMX-TESTNET-1")
	ps.AllowPrivatePeers = true
	ps.RequireTLS = true
	ps.P2PTOFU = true
	go ps.StartServer()
	waitForPeerServer(t, ps)

	// Accept TCP connections but never send TLS handshake bytes (tarpit).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tarpit: %v", err)
	}
	defer ln.Close()

	accepted := make(chan struct{})
	var acceptOnce sync.Once
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			acceptOnce.Do(func() { close(accepted) })
			go func(conn net.Conn) {
				<-time.After(20 * time.Second)
				_ = conn.Close()
			}(c)
		}
	}()

	dialErrCh := make(chan error, 1)
	go func() {
		conn, rel, err := ps.DialPeer(ln.Addr().String(), 15*time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		if rel != nil {
			rel()
		}
		dialErrCh <- err
	}()

	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("tarpit listener did not receive dial")
	}

	start := time.Now()
	if !ps.StopWithTimeout(2 * time.Second) {
		t.Fatal("StopWithTimeout blocked on in-flight tarpit dial")
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("StopWithTimeout took %v, want < 2s", elapsed)
	}

	select {
	case err := <-dialErrCh:
		if err == nil {
			t.Fatal("expected tarpit dial to fail upon shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tarpit DialPeer did not return after StopWithTimeout")
	}
}

func TestStartEmbeddedServerImmediateShutdownDoesNotLeakRunningServer(t *testing.T) {
	t.Setenv("ARMX_ALLOW_PRIVATE_PEERS", "1")
	for i := 0; i < 6; i++ {
		dir := t.TempDir()
		t.Setenv("ARMX_DATA_DIR", dir)
		bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(dir, "testnet", "blockchain.db"))
		if err != nil {
			t.Fatalf("init bc #%d: %v", i, err)
		}

		cfg := DefaultConfig()
		cfg.NetworkID = "ARMX-TESTNET-1"
		cfg.DataDir = dir
		cfg.RPCBind = "127.0.0.1"
		cfg.RPCPort = "0"
		cfg.P2PPort = getFreePort(t)
		cfg.SeedPeers = nil
		cfg.RPCUser = "testuser"
		cfg.RPCPassword = "testpassword123"

		handle, err := StartEmbeddedServer(bc, cfg)
		if err != nil {
			bc.Close()
			t.Fatalf("StartEmbeddedServer #%d: %v", i, err)
		}
		drained, err := handle.Shutdown(3 * time.Second)
		if err != nil || !drained {
			t.Fatalf("Shutdown #%d: drained=%v err=%v", i, drained, err)
		}
		if st := handle.peerServer.GetState(); st != ServerStateStopped {
			t.Fatalf("peerServer state after Shutdown #%d = %v, want stopped", i, st)
		}
	}
}

func TestCycleContextWithParentCancelsOnServerStop(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer(getFreePort(t), nil, dir, "ARMX-TESTNET-1")
	go ps.StartServer()
	waitForPeerServer(t, ps)

	ctx, cancel := ps.cycleContextWithParent(context.Background())
	defer cancel()

	if !ps.StopWithTimeout(2 * time.Second) {
		t.Fatal("StopWithTimeout failed")
	}

	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("cycleContextWithParent did not cancel when server stopped")
	}
}

func TestLocalStorageFailureDoesNotPenalizePeer(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetTargetOverrideForTesting(core.DifficultyToTarget(1))
	defer core.SetTargetOverrideForTesting(nil)

	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	dbPath := filepath.Join(dir, "testnet", "blockchain.db")
	bc, err := core.NewBlockchainWithStoragePath(1, dbPath)
	if err != nil {
		t.Fatalf("init bc: %v", err)
	}
	defer bc.Close()

	// Build a valid next block on an independent chain instance sharing the same genesis.
	producerDir := t.TempDir()
	producer, err := core.NewBlockchainWithStoragePath(1, filepath.Join(producerDir, "blockchain.db"))
	if err != nil {
		t.Fatalf("init producer: %v", err)
	}
	defer producer.Close()

	w, _ := wallet.NewWallet()
	validBlock, err := producer.MineBlockWithErr(w.Address)
	if err != nil {
		t.Fatalf("mine validBlock: %v", err)
	}

	ps := NewPeerServer(getFreePort(t), bc, dir, "ARMX-TESTNET-1")
	remoteIP := "203.0.113.55"

	// Force local storage failure by closing the underlying bbolt store while keeping bc active.
	bc.Close()

	if accepted := ps.ProcessIncomingBlock(validBlock, remoteIP, remoteIP+":19335"); accepted {
		t.Fatal("expected block not to be accepted when local DB is closed")
	}
	if score := ps.GetBanScore(remoteIP); score != 0 {
		t.Fatalf("expected ban score 0 on local storage failure, got %d", score)
	}
	if ps.isBlockNegativeCached(validBlock.Hash) {
		t.Fatal("valid block must not be placed in negative cache on local storage failure")
	}

	// Reopen a healthy chain at the same path and re-deliver the exact same block.
	bcRecovered, err := core.NewBlockchainWithStoragePath(1, dbPath)
	if err != nil {
		t.Fatalf("reopen bc: %v", err)
	}
	defer bcRecovered.Close()
	ps.Blockchain = bcRecovered

	if accepted := ps.ProcessIncomingBlock(validBlock, remoteIP, remoteIP+":19335"); !accepted {
		t.Fatal("expected valid block to be accepted once local storage recovers")
	}

	// Verify wrapped ErrLocalStorageFailure also skips penalty in handleBlockValidationError.
	ps.handleBlockValidationError("203.0.113.56", validBlock.Hash, fmt.Errorf("wrap: %w", core.ErrLocalStorageFailure))
	if score := ps.GetBanScore("203.0.113.56"); score != 0 {
		t.Fatalf("expected ban score 0 for wrapped ErrLocalStorageFailure, got %d", score)
	}
}

func TestDHTSafetyStaleBucketEvictionAndNilGuards(t *testing.T) {
	rt := NewRoutingTable("127.0.0.1:19335")
	if got := rt.FindClosestNodes(rt.LocalNode.ID, -1); got != nil {
		t.Fatalf("FindClosestNodes(-1) = %v, want nil", got)
	}
	var nilRT *RoutingTable
	if got := nilRT.FindClosestNodes([32]byte{}, 5); got != nil {
		t.Fatalf("nil RoutingTable FindClosestNodes = %v, want nil", got)
	}
	nilRT.Update("203.0.113.1:19335")

	// Fill one k-bucket with stale entries and verify Update evicts a stale one for a new peer.
	const targetCPL = 0
	var bucketPeers []string
	for port := 10000; len(bucketPeers) < KademliaK; port++ {
		addr := fmt.Sprintf("203.0.113.2:%d", port)
		h := sha256.Sum256([]byte(addr))
		if CommonPrefixLen(rt.LocalNode.ID, h) == targetCPL {
			rt.Update(addr)
			bucketPeers = append(bucketPeers, addr)
		}
	}
	rt.mu.Lock()
	for i := range rt.Buckets[targetCPL] {
		rt.Buckets[targetCPL][i].LastSeen = time.Now().Add(-3 * time.Hour)
	}
	rt.mu.Unlock()

	var freshAddr string
	for port := 20000; port < 40000; port++ {
		addr := fmt.Sprintf("203.0.113.3:%d", port)
		h := sha256.Sum256([]byte(addr))
		if CommonPrefixLen(rt.LocalNode.ID, h) == targetCPL {
			freshAddr = addr
			break
		}
	}
	if freshAddr == "" {
		t.Fatal("failed to find candidate in target bucket")
	}
	rt.Update(freshAddr)

	foundFresh := false
	for _, a := range rt.GetAllAddresses() {
		if a == freshAddr {
			foundFresh = true
			break
		}
	}
	if !foundFresh {
		t.Fatalf("expected full k-bucket with stale entries to admit %s", freshAddr)
	}

	// PruneStalePeers must prune stale DHT entries even when address book has 0 evictions.
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	staleDHT := "203.0.113.77:19335"
	ps.DHT.Update(staleDHT)
	ps.DHT.mu.Lock()
	for cpl := range ps.DHT.Buckets {
		for i := range ps.DHT.Buckets[cpl] {
			ps.DHT.Buckets[cpl][i].LastSeen = time.Now().Add(-3 * time.Hour)
		}
	}
	ps.DHT.mu.Unlock()

	pruned, err := ps.PruneStalePeers()
	if err != nil || pruned != 0 {
		t.Fatalf("PruneStalePeers = (%d, %v), want (0, nil)", pruned, err)
	}
	if len(ps.DHT.GetAllAddresses()) != 0 {
		t.Fatalf("expected stale DHT entry pruned even with 0 peer-store evictions, got %v", ps.DHT.GetAllAddresses())
	}

	// ingestDHTNodes must tolerate nil DHT and avoid refreshing LastSeen for stale peers.
	ps.AllowPrivatePeers = true
	stalePeer := "203.0.113.78:19335"
	if err := ps.AddPeer(stalePeer); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	oldTS := time.Now().Add(-3 * time.Hour)
	ps.Lock.Lock()
	ps.newPeers[stalePeer].Failures = 1
	ps.newPeers[stalePeer].LastSeen = oldTS
	ps.Lock.Unlock()
	ps.DHT.Update(stalePeer)
	ps.DHT.mu.Lock()
	for cpl := range ps.DHT.Buckets {
		for i := range ps.DHT.Buckets[cpl] {
			if ps.DHT.Buckets[cpl][i].Address == stalePeer {
				ps.DHT.Buckets[cpl][i].LastSeen = oldTS
			}
		}
	}
	ps.DHT.mu.Unlock()

	ps.ingestDHTNodes([]DHTNodeInfo{{Address: stalePeer}}, "203.0.113.99", nil)
	ps.DHT.mu.RLock()
	for cpl := range ps.DHT.Buckets {
		for _, n := range ps.DHT.Buckets[cpl] {
			if n.Address == stalePeer && !n.LastSeen.Equal(oldTS) {
				ps.DHT.mu.RUnlock()
				t.Fatalf("ingestDHTNodes refreshed LastSeen of stale peer %s", stalePeer)
			}
		}
	}
	ps.DHT.mu.RUnlock()

	ps.DHT = nil
	ps.ingestDHTNodes([]DHTNodeInfo{{Address: stalePeer}}, "203.0.113.99", nil)
}

func TestNilSessionAtomicSeenNormalizedPeerAndSameHost(t *testing.T) {
	var nilSess *outboundPeerSession
	if _, err := nilSess.roundTrip([]byte("x"), time.Second); !errors.Is(err, errSessionClosed) {
		t.Fatalf("nil roundTrip err = %v, want errSessionClosed", err)
	}
	if _, err := nilSess.readNextLine(time.Second); !errors.Is(err, errSessionClosed) {
		t.Fatalf("nil readNextLine err = %v, want errSessionClosed", err)
	}
	if err := nilSess.send([]byte("x"), time.Second); !errors.Is(err, errSessionClosed) {
		t.Fatalf("nil send err = %v, want errSessionClosed", err)
	}

	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	ps.AllowPrivatePeers = true
	ps.DisableSubnetLimit = true

	var firstCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !ps.isBlockSeenOrMark("blk-atomic-hash") {
				firstCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := firstCount.Load(); got != 1 {
		t.Fatalf("isBlockSeenOrMark returned false %d times concurrently, want 1", got)
	}

	canon := "[2001:db8::5]:19335"
	nonCanon := "[2001:0db8::5]:19335"
	if err := ps.AddPeer(canon); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	ps.Lock.Lock()
	ps.newPeers[canon].LastSeen = time.Now()
	ps.Lock.Unlock()
	if !ps.isPeerVerified(nonCanon) {
		t.Fatalf("isPeerVerified(%q) = false, want true", nonCanon)
	}
	ps.Lock.Lock()
	ps.newPeers[canon].Failures = 1
	ps.newPeers[canon].LastSeen = time.Now().Add(-3 * time.Hour)
	ps.Lock.Unlock()
	if !ps.isPeerStale(nonCanon) {
		t.Fatalf("isPeerStale(%q) = false, want true", nonCanon)
	}

	if !isSamePeerOrHost("[2001:0db8::1]:19335", "[2001:db8::1]:19335") {
		t.Fatal("expected canonicalized IPv6 endpoints to match")
	}
	if isSamePeerOrHost("127.0.0.1:19335", "127.0.0.1:19336") {
		t.Fatal("expected distinct loopback ports not to match")
	}
}

func TestEvictionRollbackStateResetAndRPCHygiene(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	ps.AllowPrivatePeers = true
	ps.DisableSubnetLimit = true

	peerA := "203.0.113.90:19335"
	if err := ps.AddPeer(peerA); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	ps.Lock.Lock()
	ps.newPeers[peerA].Failures = 1
	ps.newPeers[peerA].LastSeen = time.Now().Add(-3 * time.Hour)
	ps.Lock.Unlock()
	ps.DHT.Update(peerA)

	savePeersWriteHook = func(f *os.File, b []byte) (int, error) {
		return 0, errors.New("simulated write failure")
	}
	if _, err := ps.PruneStalePeers(); err == nil {
		savePeersWriteHook = nil
		t.Fatal("expected PruneStalePeers to fail when savePeersWriteHook fails")
	}
	savePeersWriteHook = nil

	if !ps.HasPeer(peerA) {
		t.Fatal("PruneStalePeers did not roll back evicted peer on write error")
	}
	if ps.isPeerUnreachable(peerA) {
		t.Fatal("PruneStalePeers marked peer unreachable despite save failure")
	}
	if len(ps.DHT.GetAllAddresses()) == 0 {
		t.Fatal("PruneStalePeers removed peer from DHT despite save failure")
	}

	// SetDataDir must reset ban, sync claims, and DHT state.
	ps.AddBanScore("203.0.113.91", banScoreThreshold)
	ps.recordPeerTipClaim(peerA, 500, nil)
	if err := ps.SetDataDir(t.TempDir()); err != nil {
		t.Fatalf("SetDataDir: %v", err)
	}
	if ps.IsBanned("203.0.113.91") {
		t.Fatal("SetDataDir did not reset bannedIPs")
	}
	ps.syncStateMu.Lock()
	claims := len(ps.peerTipClaims)
	ps.syncStateMu.Unlock()
	if claims != 0 {
		t.Fatalf("SetDataDir did not reset peerTipClaims (%d remaining)", claims)
	}
	if len(ps.DHT.GetAllAddresses()) != 0 {
		t.Fatalf("SetDataDir did not reset DHT (%v)", ps.DHT.GetAllAddresses())
	}

	// NewRPCHandler(bc, nil, nil, cfg) must not leak cleanup goroutines.
	bc := core.MustNewBlockchain(1)
	defer bc.Close()
	runtime.GC()
	beforeG := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		_ = NewRPCHandler(bc, nil, nil, &ServerConfig{NetworkID: "ARMX-TESTNET-1"})
	}
	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+2 {
		t.Fatalf("NewRPCHandler leaked goroutines: before=%d after=%d", beforeG, afterG)
	}

	// isAuthorizedMiner must ignore global ARMX_MINE_KEY when cfg != nil and cfg.MineKey == "".
	t.Setenv("ARMX_MINE_KEY", "global-mine-key")
	req := httptest.NewRequest(http.MethodPost, "/mine", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("X-Mine-Key", "global-mine-key")
	if isAuthorizedMiner(req, &ServerConfig{NetworkID: "ARMX-TESTNET-1", MineKey: ""}) {
		t.Fatal("isAuthorizedMiner fell back to global ARMX_MINE_KEY when cfg.MineKey was empty")
	}

	// /api/supply must report the instance's network ticker rather than global core.NetworkID().
	testBC := core.NewBlockchain(1)
	defer testBC.Close()
	handler := NewRPCHandler(testBC, nil, nil, &ServerConfig{NetworkID: "ARMX-TESTNET-1"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/supply", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/supply status = %d", rec.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /api/supply: %v", err)
	}
	wantTicker := core.TickerForNetworkID(testBC.GetNetworkID())
	if body["symbol"] != wantTicker {
		t.Fatalf("/api/supply symbol = %v, want %q", body["symbol"], wantTicker)
	}
}
