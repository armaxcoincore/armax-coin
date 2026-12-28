//go:build testhooks

package node

import (
	"context"
	"encoding/json"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

func TestClampBigIntToInt64(t *testing.T) {
	maxI64 := big.NewInt(math.MaxInt64)
	overMax := new(big.Int).Add(maxI64, big.NewInt(1))
	huge := new(big.Int).Lsh(big.NewInt(1), 200)
	negHuge := new(big.Int).Neg(huge)

	cases := []struct {
		name string
		in   *big.Int
		want int64
	}{
		{"nil", nil, 0},
		{"negative one", big.NewInt(-1), 0},
		{"negative huge", negHuge, 0},
		{"zero", big.NewInt(0), 0},
		{"normal positive", big.NewInt(123456789), 123456789},
		{"exact max int64", maxI64, math.MaxInt64},
		{"max int64 plus one", overMax, math.MaxInt64},
		{"2^200 overflow", huge, math.MaxInt64},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clampBigIntToInt64(tc.in); got != tc.want {
				t.Fatalf("clampBigIntToInt64(%v) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}

func TestMiningInfoEndpointsClampOverflowNetworkHashPS(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}

	bc, err := core.NewBlockchainWithStoragePath(2, filepath.Join(t.TempDir(), "blockchain.db"))
	if err != nil {
		t.Fatalf("NewBlockchainWithStoragePath: %v", err)
	}
	defer bc.Close()

	// Set genesis target to 1 so CalculateLWMA1() returns target=1, yielding
	// networkHashPS = (2^256 / 1) / 120 >> math.MaxInt64.
	bc.Lock.Lock()
	bc.Chain[0].Target = "0000000000000000000000000000000000000000000000000000000000000001"
	bc.Lock.Unlock()

	limiter := newIPRateLimiter()
	defer limiter.Close()
	handler := NewRPCHandler(bc, nil, limiter, &ServerConfig{
		NetworkID: core.NetworkID(),
		RPCBind:   "127.0.0.1",
	})

	for _, endpoint := range []string{"/getmininginfo", "/getnetworkhashps"} {
		t.Run(endpoint, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+endpoint, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s returned HTTP %d: %s", endpoint, rec.Code, rec.Body.String())
			}
			var payload struct {
				NetworkHashPS int64 `json:"networkhashps"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode %s: %v", endpoint, err)
			}
			if payload.NetworkHashPS != math.MaxInt64 {
				t.Fatalf("%s networkhashps = %d, want clamped math.MaxInt64 (%d)", endpoint, payload.NetworkHashPS, int64(math.MaxInt64))
			}
		})
	}
}

func TestBackgroundMiner_WaitsForSyncRelaysAndStopsCleanly(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}

	minerAddr := core.GenesisMinerForNetwork(core.NetworkID())

	t.Run("pauses while unsynced and stops on context cancel", func(t *testing.T) {
		dir := t.TempDir()
		bc, err := core.NewBlockchainWithStoragePath(2, filepath.Join(dir, "blockchain.db"))
		if err != nil {
			t.Fatalf("NewBlockchainWithStoragePath: %v", err)
		}
		defer bc.Close()

		ps := NewPeerServer(getFreePort(t), bc, dir, core.NetworkID())
		ps.syncMu.Lock()
		ps.syncingHosts["127.0.0.1"] = true
		ps.syncMu.Unlock()
		if ps.GetSyncStatus().Synced {
			t.Fatal("expected peer server with active sync to report Synced=false")
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runBackgroundMiner(ctx, bc, ps, minerAddr, 15*time.Millisecond)
		}()

		time.Sleep(120 * time.Millisecond)
		cancel()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runBackgroundMiner did not exit promptly on context cancellation")
		}

		bc.Lock.RLock()
		chainLen := len(bc.Chain)
		bc.Lock.RUnlock()
		if chainLen != 1 {
			t.Fatalf("expected 0 blocks mined while unsynced, got chain length %d", chainLen)
		}
	})

	t.Run("mines once synced and relays solved block to connected peer", func(t *testing.T) {
		dir := t.TempDir()
		bcA, err := core.NewBlockchainWithStoragePath(2, filepath.Join(dir, "node-a", "blockchain.db"))
		if err != nil {
			t.Fatalf("bcA: %v", err)
		}
		defer bcA.Close()
		bcB, err := core.NewBlockchainWithStoragePath(2, filepath.Join(dir, "node-b", "blockchain.db"))
		if err != nil {
			t.Fatalf("bcB: %v", err)
		}
		defer bcB.Close()

		portA := getFreePort(t)
		portB := getFreePort(t)
		addrB := net.JoinHostPort("127.0.0.1", portB)

		psA := NewPeerServer(portA, bcA, filepath.Join(dir, "node-a"), core.NetworkID())
		psB := NewPeerServer(portB, bcB, filepath.Join(dir, "node-b"), core.NetworkID())
		for _, peer := range []*PeerServer{psA, psB} {
			peer.RequireTLS = true
			peer.P2PTOFU = true
			peer.AllowPrivatePeers = true
			peer.DisableSubnetLimit = true
		}

		go psA.StartServer()
		go psB.StartServer()
		defer psA.Stop()
		defer psB.Stop()

		waitReady := func(ps *PeerServer) {
			t.Helper()
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if ps.GetState() == ServerStateRunning {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("peer server did not start listening")
		}
		waitReady(psA)
		waitReady(psB)

		// Establish verified P2P peer relationship from A to B so RelayBlock targets B.
		resp, err := psA.QueryPeer(addrB, Message{
			NetworkID: psA.GetNetworkID(),
			Type:      "GET_HEIGHT",
		}, 3*time.Second)
		if err != nil || resp == nil || resp.Type != "HEIGHT_RESPONSE" {
			t.Fatalf("handshake A->B failed: resp=%#v err=%v", resp, err)
		}
		if err := psA.RecordPeerSuccess(addrB, 0, psA.GetNetworkID()); err != nil {
			t.Fatalf("RecordPeerSuccess(addrB): %v", err)
		}
		if !psA.GetSyncStatus().Synced {
			t.Fatalf("expected node A to report Synced=true, got %+v", psA.GetSyncStatus())
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runBackgroundMiner(ctx, bcA, psA, minerAddr, 15*time.Millisecond)
		}()

		// Wait until Node A mines at least one block, then cancel cleanly.
		var minedHash string
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			bcA.Lock.RLock()
			if len(bcA.Chain) >= 2 {
				minedHash = bcA.Chain[1].Hash
			}
			bcA.Lock.RUnlock()
			if minedHash != "" {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("runBackgroundMiner did not exit cleanly after cancellation")
		}
		if minedHash == "" {
			t.Fatal("background miner did not mine a block while synced")
		}

		// Verify Node B automatically received block #1 via RelayBlock without manual sync.
		relayDeadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(relayDeadline) {
			bcB.Lock.RLock()
			gotHash := ""
			if len(bcB.Chain) >= 2 {
				gotHash = bcB.Chain[1].Hash
			}
			bcB.Lock.RUnlock()
			if gotHash == minedHash {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		bcB.Lock.RLock()
		bLen := len(bcB.Chain)
		bcB.Lock.RUnlock()
		t.Fatalf("peer B did not receive relayed block %s from background miner (peer B chain len=%d)", minedHash, bLen)
	})
}
